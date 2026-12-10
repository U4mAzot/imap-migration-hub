"""Real-browser smoke test of the running stack (CI only).

HTTP-client tests cannot see what only a browser does: Origin headers on form posts, cookies with
SameSite, CSP blocking scripts, JavaScript errors. A regression here once made login impossible in
Chrome while every other test was green.
"""

from __future__ import annotations

import os

import pytest

pytestmark = pytest.mark.e2e

BASE_URL = os.environ.get("E2E_BASE_URL", "")
if not BASE_URL:
    pytest.skip("E2E_BASE_URL not set", allow_module_level=True)
playwright = pytest.importorskip("playwright.sync_api")


def test_login_navigation_and_live_refresh_in_chrome() -> None:
    problems: list[str] = []
    with playwright.sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.environ.get("E2E_BROWSER_PATH") or None)
        # Chrome uses the system trust store, where the workflow installed Caddy's root CA
        context = browser.new_context()
        page = context.new_page()
        page.on("console", lambda m: problems.append(m.text) if m.type == "error" else None)
        page.on("pageerror", lambda e: problems.append(str(e)))

        page.goto(BASE_URL + "/login")
        page.fill("input[name=username]", "admin")
        page.fill("input[name=password]", os.environ["E2E_ADMIN_PASSWORD"])
        page.click("button[type=submit]")
        page.wait_for_url(BASE_URL + "/")
        assert page.locator("h1").inner_text() == "Batches"

        # import a batch through the real form (multipart upload from the browser)
        page.goto(BASE_URL + "/migrations/new")
        page.fill("input[name=name]", "browser test")
        page.set_input_files(
            "input[name=file]",
            files=[
                {
                    "name": "users.csv",
                    "mimeType": "text/csv",
                    "buffer": b"src_user,src_password,dst_user,dst_password\nold,old-pass,new,new-pass\n",
                }
            ],
        )
        page.fill("input[name=src_host]", os.environ.get("E2E_MAIL_HOST", "greenmail"))
        page.fill("input[name=dst_host]", os.environ.get("E2E_MAIL_HOST", "greenmail"))
        page.fill("input[name=src_port]", os.environ.get("E2E_MAIL_PORT", "3993"))
        page.fill("input[name=dst_port]", os.environ.get("E2E_MAIL_PORT", "3993"))
        page.click("main button[type=submit]")  # not the "Sign out" button in the header
        page.wait_for_selector("table[data-poll]")
        assert "Imported 1 mailboxes" in page.content()
        assert "built-in method" not in page.content()
        with page.expect_response(lambda r: "/api/batches/" in r.url and r.status == 200, timeout=20_000):
            pass  # the live refresh (app.js) is allowed by the CSP and authenticated

        page.click("text=Sign out")
        page.wait_for_url(BASE_URL + "/login")
        context.close()
        browser.close()
    assert problems == [], problems
