"""Test-only local browser fixture shared by timed evaluation and walkthroughs."""

import os
import secrets
import shutil
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path

import uvicorn
from playwright.sync_api import expect, sync_playwright

from sentinel.web import ORIGIN, create_app


@contextmanager
def browser_session(options=None):
    with tempfile.TemporaryDirectory() as tmp, sync_playwright() as pw:
        code = secrets.token_urlsafe()
        app = create_app(Path(tmp) / "test.sqlite3", code, options)
        server = uvicorn.Server(
            uvicorn.Config(
                app,
                host="127.0.0.1",
                port=8765,
                log_level="error",
                access_log=False,
                proxy_headers=False,
            )
        )
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        try:
            for _ in range(300):
                if server.started:
                    break
                if not thread.is_alive():
                    break
                time.sleep(0.05)
            assert server.started, (
                "Test port 8765 unavailable. Stop any running dashboard."
            )
            browser = pw.chromium.launch(
                executable_path=None
                if os.environ.get("SENTINEL_BUNDLED_CHROMIUM") == "1"
                else shutil.which("chromium")
            )
            try:
                p = browser.new_page(
                    viewport=dict(width=1366, height=768), reduced_motion="reduce"
                )
                errors = []
                p.on("pageerror", lambda exc: errors.append(str(exc)))
                p.on(
                    "request",
                    lambda r: (
                        errors.append("External request")
                        if not r.url.startswith(ORIGIN + "/")
                        else None
                    ),
                )
                p.set_default_timeout(6000)
                p.goto(ORIGIN)
                p.get_by_label("One-time code").fill(code)
                p.get_by_role("button", name="Continue").click()
                expect(p.get_by_text("Connected", exact=True)).to_be_visible()
                yield p, app.state.coordinator
                assert not errors, errors
            finally:
                browser.close()
        finally:
            server.should_exit = True
            thread.join(6)
            assert not thread.is_alive()
