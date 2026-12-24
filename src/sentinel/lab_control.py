"""Same-user controls for the disposable lab and its fixed UDP peers."""

import argparse
import fcntl
import json
import os
import threading
import uuid
from collections.abc import Callable
from contextlib import contextmanager
from pathlib import Path

from .coordinator import Coordinator
from .fixtures import scenarios
from .ipc import connect, listener, verify_peer
from .lab import HOST, PEERS, Lab

SCENARIOS = {
    "normal-traffic": "normal",
    "icmp-flood": "icmp",
    "syn-flood": "syn",
    "port-scan": "scan",
    "ssh-failures": "ssh",
    "sensitive-data": "payload",
    "service-exposure": "services",
    "blacklisted-source": "deny",
    "correlated-threats": "correlated",
}


def control_path(state: Path) -> Path:
    return state / "lab-control.sock"


@contextmanager
def controls(state: Path, lab: Lab, coordinator: Callable[[], Coordinator | None]):
    path = control_path(state)
    # Keep the lock inode across runs so a second launcher cannot replace it.
    with path.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with listener(path) as server:
            server.settimeout(0.2)
            stop = threading.Event()

            def serve():
                while not stop.is_set():
                    try:
                        connection, _ = server.accept()
                    except TimeoutError:
                        continue
                    with connection:
                        try:
                            verify_peer(connection, os.getuid())
                            connection.settimeout(1)
                            with connection.makefile("rb") as stream:
                                line = stream.readline(128)
                            result = dispatch(line, lab, coordinator)
                            connection.sendall(json.dumps(result).encode() + b"\n")
                        except (ValueError, OSError, RuntimeError) as exc:
                            try:
                                connection.sendall(
                                    json.dumps({"error": str(exc)}).encode() + b"\n"
                                )
                            except OSError:
                                pass

            thread = threading.Thread(target=serve, name="lab-control")
            thread.start()
            try:
                yield
            finally:
                stop.set()
                thread.join()


def dispatch(
    line: bytes, lab: Lab, coordinator: Callable[[], Coordinator | None]
) -> dict:
    args = line.decode().split()
    if line.endswith(b"\n"):
        if args == ["list"]:
            return lab.peer_command("list")
        if len(args) == 2 and args[0] in ("send", "start", "stop") and args[1] in PEERS:
            return lab.peer_command(*args)
        if (
            len(args) == 3
            and args[0] == "simulate"
            and args[1] in PEERS
            and args[2] in SCENARIOS
        ):
            runtime = coordinator()
            if runtime is None or runtime.stop.is_set() or runtime.failed:
                raise RuntimeError("Sentinel is unavailable")
            src = PEERS[args[1]]
            if not runtime.snapshot["verified"]:
                raise RuntimeError("Wait for firewall verification in the dashboard")
            if any(block["ip"] == src for block in runtime.snapshot["blocks"]):
                raise ValueError(
                    "Release the peer's active block before simulating a detection"
                )
            if args[2] == "blacklisted-source":
                code, receipt = runtime.command(
                    "deny",
                    {"ip": src, "reason": "Lab scenario"},
                    runtime.snapshot["run_id"],
                    str(uuid.uuid4()),
                )
                return {
                    "name": args[1],
                    "ip": src,
                    "scenario": args[2],
                    "status": receipt["status"],
                    "http_status": code,
                    "note": "Real lab blacklist entry. Remove it in Blocks.",
                }
            events = scenarios(str(uuid.uuid4()))[SCENARIOS[args[2]]]
            # Inventory fixtures include later polls. Show the first poll and
            # let the live inventory resolve it on the next successful poll.
            if args[2] == "service-exposure":
                events = events[:1]
            for _, event in events:
                runtime.submit(dict(event, src=src, dst=HOST, simulated=True))
            return {
                "name": args[1],
                "ip": src,
                "scenario": args[2],
                "submitted_synthetic_observations": len(events),
            }
    raise ValueError("Invalid lab command")


def request(state: Path, *args: str) -> dict:
    if any(
        not part or not part.isascii() or any(c.isspace() for c in part)
        for part in args
    ):
        raise ValueError("Use one word per argument")
    with connect(control_path(state), os.getuid(), timeout=8) as connection:
        connection.sendall(" ".join(args).encode() + b"\n")
        with connection.makefile("rb") as stream:
            result = json.loads(stream.readline(4096))
    if "error" in result:
        raise ValueError(result["error"])
    return result


def main():
    parser = argparse.ArgumentParser(prog="sentinel lab control")
    parser.add_argument(
        "--state", type=Path, default=Path.home() / ".local/state/sentinel-course"
    )
    parser.add_argument("action", choices=("list", "send", "start", "stop", "simulate"))
    parser.add_argument("peer", nargs="?", choices=list(PEERS))
    parser.add_argument("scenario", nargs="?", choices=list(SCENARIOS))
    args = parser.parse_args()
    try:
        print(
            json.dumps(
                request(
                    args.state,
                    *(x for x in (args.action, args.peer, args.scenario) if x),
                ),
                indent=2,
            )
        )
    except FileNotFoundError:
        parser.exit(1, "No lab control socket. Start make lab in another terminal.\n")
    except (ValueError, OSError) as exc:
        parser.exit(1, f"Lab control failed: {exc}\n")


if __name__ == "__main__":
    main()
