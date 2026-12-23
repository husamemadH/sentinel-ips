"""Launch real CLI processes and report only aggregate counts. Localhost only."""

import argparse
import json
import signal
import socket
import subprocess
import sys
import tempfile
import time
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.request import HTTPCookieProcessor, ProxyHandler, Request, build_opener

from sample import write_sample

from sentinel.web import ORIGIN


def check(tmp: Path, profile: str, args: list[str], accept):
    with socket.socket() as guard:
        guard.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        guard.bind(("127.0.0.1", 8765))
    code = tmp / "code"
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "sentinel",
            profile,
            "--code-file",
            str(code),
            "--state",
            str(tmp),
            *args,
        ],
        stdout=subprocess.DEVNULL,
        start_new_session=True,
    )
    client = build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()))
    url = ORIGIN + "/api/v1/"
    try:
        for _ in range(200):
            if proc.poll() is not None:
                raise RuntimeError("CLI exited during start")
            if code.exists() and code.stat().st_size:
                try:
                    with client.open(ORIGIN, timeout=1) as res:
                        if res.status == 200:
                            break
                except OSError:
                    pass
            time.sleep(0.1)
        else:
            raise RuntimeError("Dashboard startup timed out")
        assert code.stat().st_mode & 0o077 == 0
        request = Request(
            url + "session",
            data=json.dumps({"code": code.read_text().strip()}).encode(),
            headers={"Content-Type": "application/json", "Origin": ORIGIN},
        )
        with client.open(request, timeout=2) as res:
            session = json.load(res)
            assert session["profile"] == profile
        for _ in range(100):
            with client.open(url + "snapshot", timeout=2) as res:
                snap = json.load(res)
            if accept(snap):
                print(
                    profile,
                    json.dumps(
                        dict(
                            packets=snap["packets"],
                            queue_losses=snap["totals"]["queue_losses"],
                            findings=snap["total"],
                            health={h["component"]: h["state"] for h in snap["health"]},
                        )
                    ),
                    flush=True,
                )
                return
            time.sleep(0.2)
        raise AssertionError("Health or profile check failed")
    finally:
        if proc.poll() is None:
            proc.send_signal(signal.SIGINT)
        code_status = proc.wait(timeout=15)
        if code_status not in (0, -signal.SIGINT, 130):
            raise RuntimeError("Unclean shutdown")
        assert not code.exists(), "Login file should be removed"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--observe-config", type=Path)
    parser.add_argument("--include-lab", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("Run with assertions enabled")
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        check(tmp, "demo", [], lambda s: s["ms"] == 0 and s["profile"] == "demo")
        file = tmp / "demo.pcap"
        write_sample(file)
        check(
            tmp,
            "replay",
            ["--file", str(file), "--dest", "192.0.2.1", "--inspect"],
            lambda s: s["packets"] == 40 and s["findings"][0]["rule"] == "PAYLOAD",
        )
        if args.observe_config:

            def ready(s):
                states = {h["component"]: h["state"] for h in s["health"]}
                return (
                    s["ms"] >= 5000
                    and states["capture"] == "ok"
                    and states["journal"] in ("ok", "degraded")
                    and s["last_poll_ms"] is not None
                )

            check(tmp, "observe", ["--config", str(args.observe_config)], ready)
        if args.include_lab:
            check(
                tmp,
                "enforce",
                ["--enable-enforcement", "--lab"],
                lambda s: s["verified"] and s["lab"] and s["packets"] >= 1,
            )


if __name__ == "__main__":
    main()
