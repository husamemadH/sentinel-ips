import shutil
import tempfile
import threading
import time
from pathlib import Path

import uvicorn
from playwright.sync_api import expect, sync_playwright

from sentinel.__main__ import ORIGIN, create_app


def run():
    with tempfile.TemporaryDirectory() as tmp, sync_playwright() as pw:
        server = uvicorn.Server(
            uvicorn.Config(
                create_app(Path(tmp) / "demo.sqlite3", "test-login"),
                host="127.0.0.1",
                port=8765,
                log_level="error",
            )
        )
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        for _ in range(100):
            if server.started:
                break
            time.sleep(0.05)
        assert server.started, "Test port unavailable"
        browser = pw.chromium.launch(executable_path=shutil.which("chromium"))
        try:
            p = browser.new_page(viewport=dict(width=1366, height=820))
            errors = []
            p.on("pageerror", lambda exc: errors.append(exc))
            p.set_default_timeout(5000)
            p.goto(ORIGIN)
            p.get_by_label("One-time code").fill("test-login")

            def click(name):
                p.get_by_role("button", name=name, exact=True).click()

            click("Continue")
            p.get_by_label("Speed").select_option("20")
            click("Run scenario")
            expect(p.get_by_text("Critical", exact=True)).to_be_visible()
            expect(p.get_by_text("Simulated block · 00:09:59 left")).to_be_visible()
            p.wait_for_timeout(400)
            p.screenshot(path="docs/dashboard.png", full_page=True)
            click("Sensitive data")
            expect(p.locator("pre")).to_contain_text("SENSITIVE_FIELD")
            click("Close")
            with p.expect_download() as dl:
                p.get_by_text("CSV", exact=True).click()
            csv = dl.value.path().read_text()
            assert "PAYLOAD,90,SIMULATED" in csv and "invented-fixture" not in csv
            p.reload()
            click("Jump to expiry")
            expect(p.get_by_text("Block expired")).to_be_visible()
            p.set_viewport_size(dict(width=390, height=850))
            assert p.evaluate("document.documentElement.scrollWidth") <= 390
            p.on("dialog", lambda dialog: dialog.accept())
            click("Reset")
            expect(p.get_by_text("No findings yet.", exact=False)).to_be_visible()
            assert not errors, errors
            print("Browser walkthrough passed")
        finally:
            browser.close()
            server.should_exit = True
            thread.join(3)


if __name__ == "__main__":
    run()
