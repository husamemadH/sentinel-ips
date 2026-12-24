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
from threading import Lock

from .config import BASE
from .firewall import TABLE, Client, run
from .sensors import Endpoint

HOST = "10.77.0.1"
PEERS = {"peer-a": "10.77.0.2", "peer-b": "10.77.0.3"}
PEER = PEERS["peer-a"]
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
def namespace():
    process = subprocess.Popen(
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
    assert process.stdin and process.stdout
    try:
        if process.stdout.readline() != b"ready\n":
            raise RuntimeError("Network namespace unavailable")
        yield process.pid, ["/usr/bin/nsenter", "-t", str(process.pid), "-n"]
    finally:
        process.stdin.close()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        process.stdout.close()


@contextmanager
def network():
    ip = "/usr/bin/ip"
    with ExitStack() as stack:
        switch_pid, switch = stack.enter_context(namespace())
        run(*switch, ip, "link", "add", "br0", "type", "bridge")
        run(*switch, ip, "link", "set", "br0", "up")

        def attach(prefix, name, address, port):
            run(
                *prefix,
                ip,
                "link",
                "add",
                name,
                "type",
                "veth",
                "peer",
                "name",
                port,
                "netns",
                str(switch_pid),
            )
            run(*switch, ip, "link", "set", port, "master", "br0")
            run(*switch, ip, "link", "set", port, "up")
            run(*prefix, ip, "addr", "add", address + "/24", "dev", name)
            run(*prefix, ip, "link", "set", name, "up")
            if run(*prefix, ip, "route", "show", "default"):
                raise RuntimeError("Unexpected route")

        attach([], "lab0", HOST, "protected")
        peers = {}
        for name, address in PEERS.items():
            _, remote = stack.enter_context(namespace())
            attach(remote, "peer0", address, name)
            peers[name] = remote
        yield peers


def isolated(parent: str, directory: Path):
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
                scheduled: dict[str, float] = {}

                def deliver(name):
                    run(*remote[name], sys.executable, "-c", MESSAGE)
                    try:
                        message, address = receiver.recvfrom(16)
                        return message == b"hello" and address[0] == PEERS[name]
                    except TimeoutError:
                        return False

                while True:
                    now = time.monotonic()
                    timeout = (
                        max(0, min(scheduled.values()) - now) if scheduled else None
                    )
                    if select.select([sys.stdin], [], [], timeout)[0]:
                        line = sys.stdin.buffer.readline(128)
                        if not line:
                            break
                        parts = line.decode().split()
                        result: dict = {"error": "Unknown peer command"}
                        if parts == ["list"]:
                            result = {
                                "peers": [
                                    {
                                        "name": name,
                                        "ip": ip,
                                        "sending": name in scheduled,
                                    }
                                    for name, ip in PEERS.items()
                                ]
                            }
                        elif len(parts) == 2 and parts[1] in PEERS:
                            action, name = parts
                            result = {"name": name, "ip": PEERS[name]}
                            if action == "send":
                                result["delivery"] = (
                                    "delivered" if deliver(name) else "no delivery"
                                )
                            elif action == "start":
                                scheduled.setdefault(name, time.monotonic() + 2)
                                result["sending"] = True
                            elif action == "stop":
                                scheduled.pop(name, None)
                                result["sending"] = False
                            else:
                                result = {"error": "Unknown peer command"}
                        print(json.dumps(result), flush=True)
                    else:
                        for name, due in list(scheduled.items()):
                            if due <= time.monotonic():
                                deliver(name)
                                scheduled[name] = time.monotonic() + 2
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
    def __init__(self):
        self.lock = Lock()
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

    def peer_command(self, action: str, name: str = "") -> dict:
        if action != "list" and (
            action not in ("start", "stop", "send") or name not in PEERS
        ):
            raise ValueError("Unknown peer command")
        with self.lock:
            assert self.child.stdin
            self.child.stdin.write(f"{action} {name}\n".encode())
            self.child.stdin.flush()
            return json.loads(self.read(5))

    def delivery(self, name: str = "peer-a") -> bool:
        return self.peer_command("send", name)["delivery"] == "delivered"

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
        assert not lab.delivery() and lab.delivery("peer-b")
        assert lab.client.request()["drops"] == 1
        assert not request("remove")["deny"] and lab.delivery()
        assert PEER in request("block")["temporary"]
        assert not request("release")["temporary"]
        for protected in (
            HOST,
            "10.77.0.254",
            "10.77.0.255",
            "127.0.0.1",
            "10.77.1.2",
            "10.77.0.4",
        ):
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
        exclusions=6,
        unaffected_peer_delivery=True,
        round_trip_ms=latencies,
    )


if __name__ == "__main__":
    if sys.argv[1:2] == ["worker"]:
        isolated(sys.argv[2], Path(sys.argv[3]))
    elif sys.argv[1:] == ["verify"]:
        if not __debug__:
            raise SystemExit("Run without optimization")
        print(json.dumps(verify(), indent=2))
