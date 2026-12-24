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


def check(tmp: Path, profile: str, args: list[str], accept, exercise=None):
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
                if exercise:
                    snap = exercise(client, url)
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

            def exercise(client, url):
                def snapshot():
                    with client.open(url + "snapshot", timeout=2) as res:
                        return json.load(res)

                def wait_for(predicate):
                    for _ in range(50):
                        if predicate(snapshot()):
                            return
                        time.sleep(0.1)
                    raise AssertionError(
                        "Lab snapshot did not reach the expected state"
                    )

                def cli(*args):
                    result = subprocess.check_output(
                        [
                            sys.executable,
                            "-m",
                            "sentinel.lab_control",
                            "--state",
                            str(tmp),
                            *args,
                        ],
                        text=True,
                        timeout=10,
                    )
                    return json.loads(result)

                assert [p["ip"] for p in cli("list")["peers"]] == [
                    "10.77.0.2",
                    "10.77.0.3",
                ]
                assert cli("send", "peer-a")["delivery"] == "delivered"
                assert cli("start", "peer-b")["sending"]
                wait_for(lambda s: any(row["src"] == "10.77.0.3" for row in s["feed"]))
                assert not cli("stop", "peer-b")["sending"]
                assert not any(p["sending"] for p in cli("list")["peers"])
                wait_for(lambda s: s["packets"] >= 2)
                before = snapshot()["packets"]
                assert (
                    cli("simulate", "peer-a", "icmp-flood")[
                        "submitted_synthetic_observations"
                    ]
                    == 50
                )
                wait_for(
                    lambda s: (
                        any(
                            b["ip"] == "10.77.0.2" and b["status"] == "APPLIED"
                            for b in s["blocks"]
                        )
                        and any(
                            f["rule"] == "ICMP"
                            and f["evidence"].get("input") == "simulated"
                            for f in s["recent_findings"]
                        )
                    )
                )
                assert snapshot()["packets"] == before
                assert cli("send", "peer-a")["delivery"] == "no delivery"
                assert cli("send", "peer-b")["delivery"] == "delivered"
                wait_for(lambda s: s["totals"]["kernel_drops"] == 1)
                print(
                    "Lab CLI verified: one real kernel drop, peer-b still reached the receiver."
                )
                return snapshot()

            check(
                tmp,
                "enforce",
                ["--enable-enforcement", "--lab"],
                lambda s: (
                    s["verified"]
                    and s["lab"]
                    and any(
                        h["component"] == "capture" and h["state"] == "ok"
                        for h in s["health"]
                    )
                ),
                exercise,
            )


if __name__ == "__main__":
    main()
