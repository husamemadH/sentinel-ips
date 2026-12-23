"""Opt-in, disposable veth lab. The calling process remains outside the namespace."""

import json
import os
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from contextlib import ExitStack, contextmanager
from pathlib import Path

from .config import BASE
from .firewall import TABLE, Client, run
from .sensors import Endpoint

HOST = "10.77.0.1"
PEER = "10.77.0.2"
CONFIG = BASE / "config/lab.yaml"
# One ordinary application message, never routed outside the veth pair.
MESSAGE = "import socket; socket.socket(socket.AF_INET,socket.SOCK_DGRAM).sendto(b'hello',('10.77.0.1',18765))"


def limited(capability: str, module: str, args: list[str]) -> list[str]:
    caps = "-all" + (",+" + capability if capability else "")
    return [
        "/usr/bin/setpriv",
        "--bounding-set=" + caps,
        "--no-new-privs",
        sys.executable,
        "-m",
        module,
        *args,
    ]


@contextmanager
def service(argv: list[str], path: Path):
    process = subprocess.Popen(
        argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL
    )
    try:
        for _ in range(100):
            if process.poll() is not None:
                raise RuntimeError("Service startup failed")
            if path.is_socket():
                break
            time.sleep(0.05)
        if not path.is_socket():
            raise TimeoutError("Service startup")
        yield process
    finally:
        if process.poll() is None:
            process.terminate()
        process.wait(timeout=3)


@contextmanager
def network():
    run("/usr/bin/ip", "link", "add", "lab0", "type", "veth", "peer", "name", "peer0")
    peer = subprocess.Popen(
        [
            "/usr/bin/unshare",
            "-n",
            sys.executable,
            "-u",
            "-c",
            'import sys; print("ready"); sys.stdin.read()',
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    assert peer.stdin and peer.stdout
    try:
        if peer.stdout.readline() != b"ready\n":
            raise RuntimeError("Peer unavailable")
        remote = ["/usr/bin/nsenter", "-t", str(peer.pid), "-n"]
        run("/usr/bin/ip", "link", "set", "peer0", "netns", str(peer.pid))
        for prefix, iface, addr in [([], "lab0", HOST), (remote, "peer0", PEER)]:
            run(*prefix, "/usr/bin/ip", "addr", "add", addr + "/24", "dev", iface)
            run(*prefix, "/usr/bin/ip", "link", "set", iface, "up")
            if run(*prefix, "/usr/bin/ip", "route", "show", "default"):
                raise RuntimeError("Unexpected route")
        yield remote
    finally:
        peer.stdin.close()
        peer.wait(timeout=2)


def isolated(parent: str, directory: Path, heartbeat: bool):
    if (
        os.readlink("/proc/self/ns/net") == parent
        or socket.if_nameindex() != [(1, "lo")]
        or os.getuid() != 0
        or Path("/proc/self/uid_map").read_text().split()[-1] != "1"
    ):
        raise SystemExit("Requires a fresh mapped network namespace")
    os.umask(0o077)
    fw_socket = directory / "firewall.sock"
    fw = [
        "--config",
        str(CONFIG),
        "--uid",
        "0",
        "--socket",
        str(fw_socket),
        "--seal",
        str(directory / "seal"),
    ]
    with network() as remote:
        run("/usr/bin/nft", "create", "table", "inet", "unrelated")
        with ExitStack() as stack:
            stack.enter_context(
                service(
                    limited(
                        "net_admin", "sentinel.firewall", [*fw, "--enable-enforcement"]
                    ),
                    fw_socket,
                )
            )
            for role in ("capture", "listeners"):
                path = directory / (role + ".sock")
                stack.enter_context(
                    service(
                        limited(
                            "net_raw" if role == "capture" else "",
                            "sentinel.sensors",
                            [
                                "--role",
                                role,
                                "--socket",
                                str(path),
                                "--uid",
                                "0",
                                "--config",
                                str(CONFIG),
                            ],
                        ),
                        path,
                    )
                )
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
                receiver.bind((HOST, 18765))
                receiver.settimeout(0.35)
                print("ready", flush=True)
                while True:
                    ready = select.select(
                        [sys.stdin], [], [], 2 if heartbeat else None
                    )[0]
                    if ready:
                        op = sys.stdin.buffer.readline(32)
                        if op != b"check\n":
                            break
                    run(*remote, sys.executable, "-c", MESSAGE)
                    try:
                        received = receiver.recvfrom(16)[0] == b"hello"
                    except TimeoutError:
                        received = False
                    if ready:
                        print("delivered" if received else "filtered", flush=True)
        for action in ("dry-run", "confirm"):
            subprocess.run(
                limited("net_admin", "sentinel.firewall", [*fw, "--cleanup", action]),
                check=True,
                timeout=3,
                stdout=subprocess.DEVNULL,
            )
        tables = run("/usr/bin/nft", "list", "tables")
        if TABLE in tables or "inet unrelated" not in tables:
            raise RuntimeError("Cleanup verification failed")


class Lab:
    def __init__(self, heartbeat: bool = False):
        self.directory = tempfile.TemporaryDirectory(prefix="sentinel-lab-")
        base = Path(self.directory.name)
        self.client = Client(base / "firewall.sock", os.getuid())
        self.paths = [
            Endpoint(role, base / (role + ".sock"), os.getuid())
            for role in ("capture", "listeners")
        ]
        self.child = subprocess.Popen(
            [
                "/usr/bin/unshare",
                "-Urn",
                sys.executable,
                "-m",
                "sentinel.lab",
                "worker",
                os.readlink("/proc/self/ns/net"),
                str(base),
                "1" if heartbeat else "0",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            start_new_session=True,
        )
        try:
            if self.read(15) != "ready":
                raise OSError("Cannot start lab")
        except Exception:
            self.close(check=False)
            raise

    def read(self, timeout: float) -> str:
        assert self.child.stdout
        if not select.select([self.child.stdout], [], [], timeout)[0]:
            raise TimeoutError("Lab unavailable")
        return self.child.stdout.readline(4096).decode().strip()

    def delivery(self) -> bool:
        assert self.child.stdin
        self.child.stdin.write(b"check\n")
        self.child.stdin.flush()
        result = self.read(2)
        if result not in ("delivered", "filtered"):
            raise RuntimeError("Peer unavailable")
        return result == "delivered"

    def close(self, check=True):
        assert self.child.stdin
        self.child.stdin.close()
        try:
            code = self.child.wait(timeout=8)
        except subprocess.TimeoutExpired:
            os.killpg(self.child.pid, signal.SIGKILL)
            self.child.wait()
            raise
        finally:
            self.directory.cleanup()
        if check and code:
            raise RuntimeError("Lab cleanup not verified")


def verify() -> dict:
    lab = Lab()
    latencies = []

    def request(op, ip=PEER):
        decision = dict(op=op, src=ip, request_id=str(uuid.uuid4()), ttl=10)
        before = time.perf_counter()
        result = lab.client.request(decision)
        latencies.append(round(1000 * (time.perf_counter() - before), 3))
        return result

    try:
        assert lab.delivery()
        assert PEER in request("deny")["deny"]
        assert not lab.delivery()
        assert lab.client.request()["drops"] == 1
        assert not request("remove")["deny"] and lab.delivery()
        assert PEER in request("block")["temporary"]
        assert not request("release")["temporary"]
        for protected in (HOST, "10.77.0.254", "10.77.0.255", "127.0.0.1", "10.77.1.2"):
            try:
                request("deny", protected)
            except OSError:
                pass
            else:
                raise AssertionError("Protected address accepted")
        assert not lab.client.request()["deny"]
        assert PEER in request("block")["temporary"]
        assert not lab.delivery()
        assert lab.client.request()["drops"] == 2
        time.sleep(1)
        assert request("block")["temporary"][PEER] < 10000
        time.sleep(9.3)
        assert lab.delivery() and not lab.client.request()["temporary"]
    finally:
        lab.close()
    return dict(
        kernel_drops=2,
        delivery_before=True,
        delivery_after=True,
        ttl_expired=True,
        explicit_release=True,
        cleanup=True,
        unrelated_table_preserved=True,
        exclusions=5,
        round_trip_ms=latencies,
    )


if __name__ == "__main__":
    if sys.argv[1:2] == ["worker"]:
        isolated(sys.argv[2], Path(sys.argv[3]), sys.argv[4] == "1")
    elif sys.argv[1:] == ["verify"]:
        if not __debug__:
            raise SystemExit("Run without optimization")
        print(json.dumps(verify(), indent=2))
