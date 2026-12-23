"""Explicit kernel verification in disposable namespaces, never part of make check."""

import json
import statistics
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

from browserkit import browser_session
from playwright.sync_api import expect

from sentinel.config import Profile, load_config
from sentinel.coordinator import Options
from sentinel.fixtures import scenarios
from sentinel.lab import CONFIG, HOST, PEER, Lab, verify


def integrated() -> dict:
    lab = Lab()
    measured = []
    pending = {}
    try:
        opts = Options(
            Profile.ENFORCE,
            load_config(CONFIG),
            helper=lab.client,
            sensors=tuple(lab.paths),
            lab=True,
        )
        with browser_session(opts) as (p, controller):

            def click(name):
                p.get_by_role("button", name=name, exact=True).click()

            def until(condition):
                deadline = time.monotonic() + 7
                while not condition(controller.snapshot):
                    if time.monotonic() > deadline:
                        raise AssertionError("Lab transition timed out")
                    p.wait_for_timeout(40)

            original = controller.notify

            def sample(snapshot):
                now = time.perf_counter_ns()
                if original:
                    original(snapshot)
                if not snapshot["actions"]:
                    return
                event = snapshot["actions"][0]
                key = event.get("decision_id")
                if event["status"] == "PENDING":
                    pending.setdefault(key, now)
                if event["status"] in ("APPLIED", "RELEASED") and key in pending:
                    measured.append(round((now - pending.pop(key)) / 1e6, 3))

            controller.notify = sample
            p.on("dialog", lambda d: d.accept())
            until(
                lambda s: (
                    s["verified"]
                    and any(
                        h["component"] == "capture" and h["state"] == "ok"
                        for h in s["health"]
                    )
                )
            )
            assert lab.delivery()
            until(lambda s: s["packets"] >= 1)
            expect(p.get_by_role("button", name="Run scenario")).to_have_count(0)
            click("Blocks")
            p.get_by_label("Reason", exact=True).fill("Isolated application test")
            p.get_by_label("Duration seconds").fill("10")
            click("Add block")
            expect(p.get_by_role("button", name="Release", exact=True)).to_be_visible()
            assert not lab.delivery()
            click("Release")
            until(lambda s: not s["blocks"] and not s["pending_actions"])
            assert lab.delivery()
            click("Blacklist · 0")
            click("Add to blacklist")
            until(
                lambda s: len(s["blocks"]) == 1 and s["blocks"][0]["origin"] == "deny"
            )
            assert not lab.delivery()
            click("Remove")
            until(lambda s: not s["blocks"] and not s["pending_actions"])
            assert lab.delivery()
            # Inject normalized observations in memory. No flood packets are sent.
            for _, obs in scenarios()["icmp"]:
                controller.submit(dict(obs, src=PEER, dst=HOST))
            until(
                lambda s: (
                    bool(s["blocks"]) and s["blocks"][0]["reason"] == "FLOOD_OVERRIDE"
                )
            )
            assert not lab.delivery()
            until(lambda s: s["totals"]["kernel_drops"] == 3)
            click("Overview")
            expect(p.locator(".metric b").nth(3)).to_have_text("3")
            expect(p.locator(".toast")).to_have_count(0)
            p.screenshot(path="docs/lab.png", full_page=True)
            click("Blocks")
            click("Release")
            until(lambda s: not s["blocks"] and not s["pending_actions"])
            assert lab.delivery()
            assert len(measured) == 6, measured
            result = dict(
                passive_capture=True,
                browser_actions=True,
                synthetic_override_verified=True,
                kernel_drops=3,
                commit_to_readback_ms=measured,
                median_ms=round(statistics.median(measured), 3),
                p95_ms=max(measured),
            )
    finally:
        lab.close()
    return result


def main():
    if not __debug__:
        raise SystemExit("Tests require assertions")
    report = {
        "captured_utc": datetime.now(timezone.utc).isoformat(),
        "config_hash": load_config(CONFIG).digest,
        "revision": subprocess.check_output(
            ["git", "rev-parse", "HEAD"], text=True
        ).strip()
        if Path(".git").exists()
        else "source archive",
        "nft": subprocess.check_output(
            ["/usr/bin/nft", "--version"], text=True
        ).strip(),
        "boundary": "disposable user and network namespaces, no external route",
        "helper": verify(),
        "application": integrated(),
    }
    text = json.dumps(report, indent=2)
    Path("docs/lab-results.json").write_text(text + "\n")
    print(text)


if __name__ == "__main__":
    main()
