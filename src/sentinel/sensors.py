"""Single-purpose collectors. Raw packets and journal text stay in these processes."""

import argparse
import json
import os
import queue
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
from ipaddress import ip_address
from pathlib import Path
from typing import Callable

import psutil

from .config import Config, Profile, config_for, load_config
from .ipc import connect, listener, resolve_uid, verify_peer
from .observations import journal, packet, validated

MAX_FRAME = 1024 * 1024
ROLES = ("capture", "journal", "listeners")
KINDS = {"capture": "packet", "journal": "ssh", "listeners": "listeners"}


def addresses(cfg: Config) -> set[str]:
    interface = cfg.live.interface
    ips = psutil.net_if_addrs()
    if not interface or interface not in ips:
        raise ValueError("Configured interface unavailable")
    own = {a.address for a in ips[interface] if a.family == socket.AF_INET}
    if not set(cfg.live.local_ipv4) <= own:
        raise ValueError(
            "Configured destinations must belong to the selected interface"
        )
    return {
        a.address
        for values in ips.values()
        for a in values
        if a.family == socket.AF_INET
    }


def inventory() -> dict:
    rows: list[dict] = []
    limited = False
    complete = True
    try:
        sockets = psutil.net_connections(kind="tcp")
        for entry in sockets:
            if entry.status != psutil.CONN_LISTEN or not entry.laddr:
                continue
            if len(rows) >= 4096:
                complete = False
                break
            process = None
            if entry.pid:
                try:
                    process = psutil.Process(entry.pid).name()[:64]
                except psutil.Error:
                    pass
            if not process:
                limited = True
            addr = ip_address(entry.laddr.ip.split("%")[0])
            rows.append(
                dict(
                    bind=str(addr),
                    port=entry.laddr.port,
                    pid=entry.pid or None,
                    process=process,
                )
            )
        # A missing process name doesn't necessarily mean a missing binding.
        for path, version in (("/proc/net/tcp", 4), ("/proc/net/tcp6", 6)):
            if not Path(path).exists():
                if version == 4:
                    complete = False
                continue
            with open(path) as f:
                visible = sum(1 for line in f if line.split()[3:4] == ["0A"])
            if visible > sum(ip_address(r["bind"]).version == version for r in rows):
                complete = False
    except (psutil.Error, OSError, ValueError):
        return dict(kind="listeners", rows=[], complete=False, visibility="unavailable")
    return validated(
        dict(
            kind="listeners",
            rows=rows,
            complete=complete,
            visibility="limited" if limited or not complete else "full",
        )
    )


def inserts(component, state, reason, **kwargs):
    return dict(
        kind="health", component=component, state=state, reason_code=reason, **kwargs
    )


@contextmanager
def child(args):
    proc = subprocess.Popen(
        args,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        stdin=subprocess.DEVNULL,
    )
    try:
        yield proc
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        if proc.stdout:
            proc.stdout.close()


def follow(stop, emit, lab_journal: bool = False):
    last = None
    gap = False
    while not stop.is_set():
        args = [
            "/usr/bin/journalctl",
            "--no-pager",
            "--boot",
            "--output=json",
            "--follow",
            "--unit=ssh.service",
            "--unit=sshd.service",
            "--output-fields=MESSAGE,_COMM,_SYSTEMD_UNIT",
        ]
        if lab_journal:
            # Joining a network namespace does not isolate journal files.
            args.append("--namespace=sentinel-course")
        if last:
            args += ["--after-cursor", last, "--no-tail"]
        else:
            args += ["--lines=0"]
        with child(args) as proc:
            if stop.wait(0.2):
                return
            if proc.poll() is None:
                # Reading a user's own journal can succeed without system coverage.
                system = os.getuid() == 0 or any(
                    os.access(p, os.R_OK)
                    for base in ("/var/log/journal", "/run/log/journal")
                    for p in Path(base).glob("*/system.journal")
                    if (
                        p.parent.name.endswith(".sentinel-course")
                        if lab_journal
                        else "." not in p.parent.name
                    )
                )
                emit(
                    inserts(
                        "journal",
                        "ok" if system and not gap else "degraded",
                        "gap"
                        if gap
                        else "following"
                        if system
                        else "system_access_unverified",
                    )
                )
            for line in proc.stdout:
                if stop.is_set():
                    return
                if len(line) > 32768:
                    continue
                try:
                    record = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(record, dict):
                    continue
                pointer = record.get("__CURSOR")
                if isinstance(pointer, str) and len(pointer) <= 1024:
                    last = pointer
                failed = journal(record)
                if failed:
                    emit(failed)
                elif isinstance(record.get("MESSAGE"), str) and record[
                    "MESSAGE"
                ].startswith("Failed password"):
                    emit(inserts("journal", "degraded", "unsupported_format"))
            if proc.poll() and last:
                last = None
                gap = True
        emit(inserts("journal", "down", "reader_interrupted"))
        stop.wait(2)


def capture(stop, emit, cfg: Config, backend: str, counters: Counter):
    from scapy.layers import inet, l2  # noqa: F401

    destinations = set(cfg.live.local_ipv4)
    local = addresses(cfg)
    expression = (
        "ip and (" + " or ".join(f"dst host {x}" for x in sorted(destinations)) + ")"
    )

    def accept(frame):
        item = packet(frame, destinations, cfg.policy.inspect_payload, counters)
        if item and item["src"] not in local:
            emit(item)

    if backend == "scapy":
        from scapy.sendrecv import AsyncSniffer

        sniffer = AsyncSniffer(
            iface=cfg.live.interface,
            filter=expression,
            promisc=False,
            store=False,
            prn=accept,
            started_callback=lambda: emit(inserts("capture", "ok", "listening")),
        )
        sniffer.start()
        try:
            while not stop.wait(0.2):
                if not sniffer.running:
                    raise RuntimeError("Capture stopped")
        finally:
            if sniffer.running:
                sniffer.stop()
    else:
        from scapy.utils import PcapReader

        # Dumpcap supplies a classic PCAP pipe. No temporary capture on disk.
        with child(
            [
                "/usr/bin/dumpcap",
                "-p",
                "-q",
                "-P",
                "-i",
                cfg.live.interface,
                "-s",
                "2200" if cfg.policy.inspect_payload else "128",
                "-f",
                expression,
                "-w",
                "-",
            ]
        ) as proc:
            with PcapReader(proc.stdout) as reader:
                emit(inserts("capture", "ok", "listening"))
                for frame in reader:
                    if stop.is_set():
                        break
                    accept(frame)


def producer(role, cfg, backend, stop, emit, counters, lab_journal=False):
    try:
        if role == "capture":
            capture(stop, emit, cfg, backend, counters)
        elif role == "journal":
            follow(stop, emit, lab_journal)
        else:
            while not stop.is_set():
                item = inventory()
                emit(item)
                emit(
                    inserts(
                        role,
                        "ok" if item["visibility"] == "full" else "degraded",
                        item["visibility"],
                    )
                )
                stop.wait(15)
    except Exception:
        # No raw error text may reach telemetry.
        pass
    if not stop.is_set():
        emit(inserts(role, "down", "collector_unavailable"))


def serve(
    path: Path,
    expected_uid: int,
    role: str,
    cfg: Config,
    backend: str,
    lab_journal: bool = False,
):
    with listener(path) as server:
        while True:
            conn, _ = server.accept()
            with conn:
                try:
                    verify_peer(conn, expected_uid)
                except PermissionError:
                    continue
                conn.settimeout(2)
                stop = threading.Event()
                events: queue.Queue = queue.Queue(8192)
                counters: Counter = Counter()
                lost = 0

                def emit(item):
                    nonlocal lost
                    try:
                        events.put_nowait(item)
                    except queue.Full:
                        lost += 1

                worker = threading.Thread(
                    target=producer,
                    args=(role, cfg, backend, stop, emit, counters, lab_journal),
                    daemon=True,
                )
                worker.start()
                last = inserts(role, "degraded", "starting")
                next_health = time.monotonic() + 2
                try:
                    while True:
                        if time.monotonic() >= next_health:
                            if role == "capture":
                                try:
                                    addresses(cfg)
                                except ValueError:
                                    last = inserts(role, "down", "address_changed")
                                    stop.set()
                            item = dict(last, lost_count=lost, counters=dict(counters))
                            next_health = time.monotonic() + 2
                        else:
                            try:
                                item = events.get(timeout=0.2)
                            except queue.Empty:
                                continue
                            if item["kind"] == "health":
                                last = item
                        if lost and item["kind"] == "health" and item["state"] == "ok":
                            item.update(state="degraded", reason_code="sensor_overflow")
                        data = json.dumps(item, separators=(",", ":")).encode() + b"\n"
                        if len(data) <= MAX_FRAME:
                            conn.sendall(data)
                        else:
                            lost += 1
                except OSError:
                    pass
                finally:
                    stop.set()
                    worker.join(0.4)
                    # A blocking OS read cannot be cancelled safely from this thread.
                    # Exit for supervisor restart instead of leaving an orphan reader.
                    if worker.is_alive():
                        return


@dataclass(frozen=True)
class Endpoint:
    role: str
    path: Path
    uid: int


def subscribe(
    endpoint: Endpoint, stop: threading.Event, submit: Callable, config: Config
):
    role = endpoint.role
    while not stop.is_set():
        try:
            with (
                connect(endpoint.path, endpoint.uid, 6) as sock,
                sock.makefile("rb") as stream,
            ):
                while not stop.is_set():
                    raw = stream.readline(MAX_FRAME + 1)
                    if not raw or len(raw) > MAX_FRAME or not raw.endswith(b"\n"):
                        raise ValueError
                    event = validated(json.loads(raw))
                    if event["kind"] == "health":
                        if event["component"] != role:
                            raise ValueError
                    elif event["kind"] != KINDS[role]:
                        raise ValueError
                    if role == "capture" and event["kind"] == "packet":
                        if (
                            event["dst"] not in config.live.local_ipv4
                            or event["src"] in config.live.local_ipv4
                        ):
                            continue
                        if not config.policy.inspect_payload:
                            event["labels"] = []
                    submit(event)
        except (ValueError, OSError, TypeError):
            submit(inserts(role, "down", "sensor_disconnected"))
        stop.wait(1)


class LocalSensors:
    """Convenience launcher for a non-root local observe session."""

    def __init__(self, config: Path):
        self.tmp = tempfile.TemporaryDirectory(prefix="sentinel-observe-")
        self.paths = [
            Endpoint(role, Path(self.tmp.name) / (role + ".sock"), os.getuid())
            for role in ROLES
        ]
        self.children: list[subprocess.Popen] = []
        try:
            for endpoint in self.paths:
                self.children.append(
                    subprocess.Popen(
                        [
                            sys.executable,
                            "-m",
                            "sentinel.sensors",
                            "--role",
                            endpoint.role,
                            "--config",
                            str(config),
                            "--socket",
                            str(endpoint.path),
                            "--uid",
                            str(os.getuid()),
                            "--backend",
                            "dumpcap",
                        ],
                        start_new_session=True,
                    )
                )
        except Exception:
            self.close()
            raise

    def close(self):
        import signal

        for proc in self.children:
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
            proc.wait(timeout=3)
        self.tmp.cleanup()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--role", required=True, choices=ROLES)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--socket", type=Path, required=True)
    parser.add_argument("--uid", type=resolve_uid, required=True)
    parser.add_argument("--backend", choices=("scapy", "dumpcap"), default="scapy")
    parser.add_argument(
        "--lab-journal",
        action="store_true",
        help="Follow only the sentinel-course journal namespace",
    )
    args = parser.parse_args()
    os.umask(0o077)
    cfg = config_for(Profile.OBSERVE, load_config(args.config))
    serve(args.socket, args.uid, args.role, cfg, args.backend, args.lab_journal)


if __name__ == "__main__":
    main()
