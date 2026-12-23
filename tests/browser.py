"""Exercise the presentation exclusively through the dashboard's visible controls."""

import csv
import os
import tempfile
from pathlib import Path

from browserkit import browser_session
from playwright.sync_api import expect

from sentinel.config import Profile, defaults, load_config
from sentinel.coordinator import Options
from sentinel.fixtures import packet, scenarios


def run():
    with browser_session() as (p, _):

        def click(name):
            p.get_by_role("button", name=name, exact=True).click()

        def capture(name):
            expect(p.locator(".toast")).to_have_count(0)
            if os.getenv("SCREENSHOTS"):
                p.screenshot(path="docs/" + name + ".png", full_page=True)

        def play(name):
            p.get_by_label("Scenario", exact=True).select_option(name)
            p.get_by_label("Speed").select_option("20")
            click("Run scenario")

        p.on("dialog", lambda dialog: dialog.accept())
        play("normal")
        expect(p.locator(".metric b").first).to_have_text("100")
        expect(p.locator(".metric b").nth(1)).to_have_text("0")
        capture("normal")
        click("Reset")
        play("correlated")
        expect(p.get_by_text("Critical", exact=True)).to_be_visible()
        expect(p.get_by_text("Simulated block · 00:09:59 left")).to_be_visible()
        expect(p.locator(".metric b")).to_have_text(["17", "3", "1", "1", "0"])
        expect(p.locator(".risk b")).to_have_text("90")
        expect(p.locator(".risk .pair strong")).to_have_text(["+30", "+35", "+25"])
        capture("dashboard")
        click("Sensitive data")
        expect(p.locator("pre")).to_contain_text("SENSITIVE_FIELD")
        assert "invented-fixture" not in p.content()
        expect(p.get_by_text("Score 65 → 90", exact=False)).to_be_visible()
        click("Close")
        with p.expect_download() as dl:
            p.get_by_text("CSV", exact=True).click()
        exported = dl.value.path().read_text()
        rows = list(csv.DictReader(exported.splitlines()))
        assert "invented-fixture" not in exported
        assert [(r["rule"], r["score_after"], r["action"]) for r in rows] == [
            ("PAYLOAD", "90", "SIMULATED"),
            ("SSH", "65", "ALERTED"),
            ("SCAN", "30", "ALERTED"),
        ]
        p.reload()
        click("Jump to expiry")
        expect(p.get_by_text("Block expired")).to_be_visible()
        expect(p.locator(".metric b").nth(2)).to_have_text("0")
        capture("expired")
        click("Incidents")
        p.get_by_label("Severity").select_option("critical")
        click("Apply")
        expect(p.locator("tbody tr")).to_have_count(1)
        with p.expect_download() as dl:
            p.get_by_text("Export matching CSV").click()
        assert len(dl.value.path().read_text().splitlines()) == 2
        p.get_by_role("button", name="Sensitive data").focus()
        p.keyboard.press("Enter")
        expect(p.get_by_role("dialog")).to_be_visible()
        p.keyboard.press("Escape")
        expect(p.get_by_role("dialog")).not_to_be_visible()
        click("Risk profiles")
        click("192.0.2.10")
        expect(p.get_by_text("Score history")).to_be_visible()
        click("Close")
        click("Traffic")
        click("Pause display")
        p.get_by_label("Protocol").select_option("TCP")
        expect(p.locator("tbody tr")).to_have_count(17)
        click("Resume display")
        click("Blocks")
        p.get_by_label("Reason", exact=True).fill("Classroom demonstration")
        click("Add block")
        click("Release")
        p.get_by_role("button", name="Blacklist · 0").click()
        click("Add to blacklist")
        click("Remove")
        expect(p.get_by_text("No blacklisted addresses")).to_be_visible()
        click("Reports")
        expect(p.get_by_text("Audit log")).to_be_visible()
        click("Settings")
        p.get_by_label("Ban seconds").fill("30")
        click("Save settings")
        expect(p.get_by_text("v2 ·", exact=False)).to_be_visible()
        click("Overview")
        click("Reset")
        expect(p.get_by_text("No findings yet.", exact=False)).to_be_visible()
        p.get_by_label("Scenario", exact=True).select_option("services")
        click("Run scenario")
        click("Pause")
        click("Services")
        expect(p.get_by_text("Review exposed port")).to_be_visible()
        click("Demo center")
        click("Resume")
        click("Pause")
        p.get_by_label("Milliseconds").fill("30000")
        click("Advance ms")
        click("Services")
        expect(p.get_by_text("No current bindings")).to_be_visible()
        click("Overview")
        p.set_viewport_size(dict(width=390, height=850))
        assert p.evaluate("document.documentElement.scrollWidth") <= 390
        click("Reset")
        expect(p.get_by_text("No findings yet.", exact=False)).to_be_visible()
        play("correlated")
        expect(p.locator(".risk b")).to_have_text("90")
        assert p.evaluate("document.documentElement.scrollWidth") <= 390
        click("Toggle navigation")
        click("Reports")
        assert p.evaluate("document.documentElement.scrollWidth") <= 390
        p.set_viewport_size(dict(width=1366, height=768))
        already_offline = not p.evaluate("navigator.onLine")
        p.context.set_offline(True)
        if already_offline:
            # A loopback-only browser is offline before Playwright cuts HTTP.
            # Trigger the same transition event so the open stream rechecks
            # localhost against the actual disconnected browser transport.
            p.evaluate("window.dispatchEvent(new Event('offline'))")
        expect(p.get_by_text("Disconnected.", exact=False)).to_be_visible(timeout=12000)
        p.context.set_offline(False)
        expect(p.get_by_text("Connected", exact=True)).to_be_visible(timeout=20000)
        click("Overview")
        expect(p.locator(".metric b")).to_have_text(["17", "3", "1", "1", "0"])
        click("Sign out")
        expect(p.get_by_label("One-time code")).to_be_visible()
        print(
            "Browser demo, risk, settings, reports, releases, service resolution, responsive layout and recovery passed"
        )


def replay_view():
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether
    from scapy.utils import wrpcap

    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "sample.pcap"
        data = (
            Ether(src="00:00:00:00:00:01", dst="00:00:00:00:00:02")
            / IP(src="192.0.2.22", dst="192.0.2.1")
            / TCP(dport=8080)
            / b"api_key=invented-fixture"
        )
        wrpcap(str(path), [data])
        with browser_session(
            Options(Profile.REPLAY, defaults(), path, ("192.0.2.1",), True)
        ) as (p, _):
            expect(p.get_by_role("button", name="Sensitive data")).to_be_visible()
            expect(p.get_by_role("button", name="Run scenario")).to_have_count(0)
            assert "invented-fixture" not in p.content()
            p.get_by_role("button", name="Blocks").click()
            expect(p.get_by_role("button", name="Add block")).to_have_count(0)
            print("Read-only replay browser check passed")


def observe_view():
    opts = Options(Profile.OBSERVE, load_config(Path("config/lab.yaml")))
    with browser_session(opts) as (page, c):

        def click(label):
            page.get_by_role("button", name=label, exact=True).click()

        page.on("dialog", lambda d: d.accept())
        expect(page.get_by_role("button", name="Run scenario")).to_have_count(0)
        expect(page.locator(".metric").nth(2)).to_contain_text("Recommendations")
        expect(page.get_by_role("button", name="Demo center")).to_have_count(0)
        for _, obs in scenarios()["icmp"]:
            c.submit(dict(obs, src="10.77.0.2", dst="10.77.0.1"))
        expect(page.locator(".metric b").nth(2)).to_have_text("1")
        click("Blocks")
        page.get_by_label("Source IPv4").fill("10.77.0.3")
        page.get_by_label("Reason", exact=True).fill("Observation only")
        click("Log recommendation")
        expect(page.get_by_text("Would block", exact=True).first).to_be_visible()
        click("Blacklist · 0")
        click("Add to blacklist")
        expect(page.get_by_role("button", name="Remove", exact=True)).to_be_visible()
        c.submit(dict(packet(443, ack=True), src="10.77.0.3", dst="10.77.0.1"))
        click("Overview")
        expect(page.locator(".metric b").nth(0)).to_have_text("51")
        expect(page.locator(".metric b").nth(1)).to_have_text("2")
        assert (
            c.snapshot["totals"]["blocked"] == 0
            and c.snapshot["totals"]["kernel_drops"] is None
        )
        assert not c.snapshot["blocks"]
        click("Blocks")
        click("Blacklist · 1")
        click("Remove")
        expect(page.get_by_text("No blacklisted addresses")).to_be_visible()
        print(
            "Observation browser mode passed. Recommendations and blacklist edits verified without filtering."
        )


if __name__ == "__main__":
    run()
    replay_view()
    observe_view()
