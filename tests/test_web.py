"""Web app behaviour and security checks (the in-process half of the pentest; ZAP covers the running container)."""

from __future__ import annotations

import base64
import csv
import io
import re
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient

from imap_migration_hub.config import Settings
from imap_migration_hub.db import Store
from imap_migration_hub.models import Mode, Status
from imap_migration_hub.security import Vault, verify_password
from imap_migration_hub.web.app import DUMMY_HASH, SESSION_COOKIE, create_app

from .conftest import ADMIN_PASSWORD, KEY, public_resolver

CSV = (
    "src_user,src_password,dst_user,dst_password,src_host,dst_host\n"
    "anna@a.pl,Old-Secret-1,anna@b.pl,New-Secret-1,imap.a.pl,imap.b.pl\n"
    "bad row,,x,y,imap.a.pl,imap.b.pl\n"
    "=cmd|' /C calc'!A0,Old-Secret-2,<script>alert(1)</script>@b.pl,New-Secret-2,imap.a.pl,imap.b.pl\n"
)
HIDDEN = re.compile(r'name="csrf" value="([^"]+)"')


@pytest.fixture
def app_store(settings: Settings) -> Store:
    store = Store(settings.db_path)
    store.init()
    return store


@pytest.fixture
def client(settings: Settings, app_store: Store) -> TestClient:
    app = create_app(settings, store=app_store, vault=Vault(KEY), resolver=public_resolver)
    return TestClient(app, base_url="http://hub.test")


def flash(r) -> str:  # type: ignore[no-untyped-def]
    """The status message set by a redirect (kept in a short-lived cookie, never in the URL)."""
    from urllib.parse import unquote

    cookie = next((h for h in r.headers.get_list("set-cookie") if h.startswith("imh_flash=")), "")
    return unquote(cookie.split(";")[0].split("=", 1)[1]) if cookie else ""


def csrf_of(html: str) -> str:
    match = HIDDEN.search(html)
    assert match, "no CSRF token in the page"
    return match.group(1)


def login(client: TestClient, password: str = ADMIN_PASSWORD, user: str = "admin") -> tuple[int, str]:
    page = client.get("/login")
    token = csrf_of(page.text)
    r = client.post("/login", data={"username": user, "password": password, "csrf": token}, follow_redirects=False)
    return r.status_code, r.text


@pytest.fixture
def authed(client: TestClient) -> tuple[TestClient, str]:
    status, _ = login(client)
    assert status == 303
    token = csrf_of(client.get("/").text)
    return client, token


def upload(client: TestClient, token: str, text: str = CSV, **form: str):  # type: ignore[no-untyped-def]
    return client.post(
        "/migrations",
        data={"csrf": token, "name": "Acme", **form},
        files={"file": ("users.csv", text.encode(), "text/csv")},
        follow_redirects=False,
    )


# --------------------------------------------------------------------------- authentication


def test_pages_require_login(client: TestClient) -> None:
    for path in (
        "/",
        "/migrations/new",
        "/cleanups/new",
        "/batches/1",
        "/jobs/1",
        "/audit",
        "/jobs/1/log",
        "/batches/1/report.csv",
        "/templates/migration.csv",
    ):
        r = client.get(path, follow_redirects=False)
        assert r.status_code == 303, path
        assert r.headers["location"] == "/login"
    api = client.get("/api/batches/1")
    assert api.status_code == 401
    assert api.json() == {"detail": "authentication required"}


def test_login_logout(client: TestClient) -> None:
    status, _ = login(client)
    assert status == 303
    cookie = client.cookies.get(SESSION_COOKIE)
    assert cookie
    page = client.get("/")
    assert page.status_code == 200
    assert "Batches" in page.text
    r = client.post("/logout", data={"csrf": csrf_of(page.text)}, follow_redirects=False)
    assert r.status_code == 303
    client.cookies.set(SESSION_COOKIE, cookie)  # a stolen copy of the old cookie no longer works
    assert client.get("/", follow_redirects=False).status_code == 303


def test_session_cookie_flags(settings: Settings, app_store: Store) -> None:
    app = create_app(replace(settings, cookie_secure=True), store=app_store, vault=Vault(KEY), resolver=public_resolver)
    client = TestClient(app, base_url="https://hub.test")
    page = client.get("/login")
    assert "Strict-Transport-Security" in page.headers
    r = client.post(
        "/login",
        data={"username": "admin", "password": ADMIN_PASSWORD, "csrf": csrf_of(page.text)},
        follow_redirects=False,
    )
    cookie = next(h for h in r.headers.get_list("set-cookie") if h.startswith(SESSION_COOKIE))
    assert "HttpOnly" in cookie
    assert "Secure" in cookie
    assert "SameSite=strict" in cookie


def test_session_token_is_stored_hashed(client: TestClient, app_store: Store) -> None:
    login(client)
    token = client.cookies.get(SESSION_COOKIE)
    with app_store.connect() as conn:
        stored = [r[0] for r in conn.execute("SELECT token_hash FROM sessions")]
    assert token not in stored
    assert len(stored) == 1


def test_wrong_credentials(client: TestClient) -> None:
    status, html = login(client, password="wrong")
    assert status == 401
    assert "Wrong user name or password" in html
    status, html = login(client, user="root", password=ADMIN_PASSWORD)
    assert status == 401  # same answer for unknown users


def test_brute_force_lockout(client: TestClient, app_store: Store) -> None:
    for _ in range(3):
        assert login(client, password="guess")[0] == 401
    status, html = login(client)  # even the right password is refused while locked
    assert status == 429
    assert "Too many failed attempts" in html
    actions = [e["action"] for e in app_store.recent_audit()]
    assert actions.count("login.failed") == 3
    assert "login.blocked" in actions


def test_login_requires_prelogin_token(client: TestClient) -> None:
    r = client.post("/login", data={"username": "admin", "password": ADMIN_PASSWORD, "csrf": "forged"})
    assert r.status_code == 403
    client.get("/login")
    r = client.post("/login", data={"username": "admin", "password": ADMIN_PASSWORD, "csrf": "forged"})
    assert r.status_code == 403


# --------------------------------------------------------------------------- CSRF, origin and transport rules


def test_csrf_required_for_state_changes(authed: tuple[TestClient, str]) -> None:
    client, token = authed
    assert upload(client, "wrong").status_code == 403
    r = upload(client, token)
    batch_id = r.headers["location"].split("/")[2]
    for path in (
        f"/batches/{batch_id}/start",
        f"/batches/{batch_id}/cancel",
        f"/batches/{batch_id}/wipe",
        f"/batches/{batch_id}/delete",
        "/logout",
    ):
        assert client.post(path, data={"mode": "run"}).status_code == 403, path


def test_cross_origin_post_blocked(authed: tuple[TestClient, str]) -> None:
    client, token = authed
    r = client.post("/logout", data={"csrf": token}, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403
    r = client.post("/logout", data={"csrf": token}, headers={"Referer": "https://evil.example/x"})
    assert r.status_code == 403


def test_null_origin_from_real_browsers_is_accepted(client: TestClient) -> None:
    """Chrome sends "Origin: null" on form posts in some modes; the login must still work (regression)."""
    token = csrf_of(client.get("/login").text)
    data = {"username": "admin", "password": ADMIN_PASSWORD, "csrf": token}
    r = client.post("/login", data=data, headers={"Origin": "null"}, follow_redirects=False)
    assert r.status_code == 303
    page = client.get("/")
    r = client.post(
        "/logout",
        data={"csrf": csrf_of(page.text)},
        headers={"Origin": "null", "Referer": "https://evil.example/"},
        follow_redirects=False,
    )
    assert r.status_code == 403  # null origin falls back to the Referer, which is foreign


def test_upload_size_limit(settings: Settings, app_store: Store) -> None:
    app = create_app(replace(settings, max_upload_kb=1), store=app_store, vault=Vault(KEY), resolver=public_resolver)
    client = TestClient(app, base_url="http://hub.test")
    login(client)
    token = csrf_of(client.get("/").text)
    big = CSV + ("x" * 2000 + "\n")
    r = upload(client, token, big)
    assert r.status_code == 200
    assert "larger than 1 KB" in r.text
    huge = client.post(
        "/migrations", content=b"x" * 200_000, headers={"Content-Type": "multipart/form-data; boundary=x"}
    )
    assert huge.status_code == 413


def test_security_headers(client: TestClient) -> None:
    r = client.get("/login")
    h = r.headers
    assert "script-src 'self'" in h["Content-Security-Policy"]
    assert "unsafe-inline" not in h["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in h["Content-Security-Policy"]
    assert h["X-Frame-Options"] == "DENY"
    assert h["X-Content-Type-Options"] == "nosniff"
    assert h["Referrer-Policy"] == "same-origin"
    assert h["Cache-Control"] == "no-store"
    assert h["Cross-Origin-Embedder-Policy"] == "require-corp"
    assert "server" not in {k.lower() for k in h}
    assert "<script>" not in r.text.replace('<script src="/static/app.js" defer></script>', "")  # no inline JS


def test_no_api_docs_and_custom_errors(client: TestClient) -> None:
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404
    r = client.get("/does-not-exist")
    assert r.status_code == 404
    assert "Traceback" not in r.text


def test_healthz_and_static(client: TestClient) -> None:
    assert client.get("/healthz").json()["status"] == "ok"
    js = client.get("/static/app.js")
    assert js.status_code == 200
    assert "innerHTML" not in js.text  # DOM is built with textContent only
    assert client.get("/static/../app.py").status_code == 404


# --------------------------------------------------------------------------- batches and jobs


def test_import_batch(authed: tuple[TestClient, str], app_store: Store) -> None:
    client, token = authed
    r = upload(client, token)
    assert r.status_code == 303
    assert flash(r) == "Imported 2 mailboxes, 1 rows rejected"
    assert "?" not in r.headers["location"]
    page = client.get(r.headers["location"])
    assert "Imported 2 mailboxes" in page.text  # shown once ...
    assert "Imported 2 mailboxes" not in client.get(r.headers["location"]).text  # ... then gone
    assert page.status_code == 200
    assert "1 CSV rows were rejected" in page.text
    assert "Line 3" in page.text
    for secret in ("Old-Secret-1", "New-Secret-1", "Old-Secret-2"):
        assert secret not in page.text
    assert "<script>alert(1)</script>" not in page.text  # escaped
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page.text
    api = client.get("/api/batches/1").json()
    assert api["batch"]["total"] == 2
    assert "Secret" not in str(api)
    assert app_store.recent_audit()[0]["action"] == "batch.create.migrate"


def test_import_errors_are_shown(authed: tuple[TestClient, str]) -> None:
    client, token = authed
    r = upload(client, token, "nothing useful")
    assert r.status_code == 200
    assert "separator" in r.text
    r = upload(client, token, "src_user,src_password,dst_user,dst_password\na,,b,\n")
    assert "no valid rows" in r.text
    r = upload(client, token, CSV, src_security="plain")
    assert "ssl or starttls" in r.text
    r = upload(client, token, CSV, src_port="abc")
    assert "invalid default port" in r.text


def test_defaults_from_form(authed: tuple[TestClient, str], app_store: Store) -> None:
    client, token = authed
    r = upload(
        client,
        token,
        "src_user,src_password,dst_user,dst_password\na@a.pl,p1,a@b.pl,p2\n",
        src_host="mail.old.pl",
        dst_host="outlook.office365.com",
        dst_security="starttls",
        dst_port="143",
    )
    assert r.status_code == 303
    job = app_store.list_jobs(1)[0]
    assert (job.src_host, job.dst_host, job.dst_port) == ("mail.old.pl", "outlook.office365.com", 143)


def test_batch_lifecycle(authed: tuple[TestClient, str], app_store: Store) -> None:
    client, token = authed
    upload(client, token)
    r = client.post("/batches/1/start", data={"csrf": token, "mode": "check"}, follow_redirects=False)
    assert flash(r) == "Queued 2 jobs"
    assert {j.mode for j in app_store.list_jobs(1)} == {Mode.CHECK}
    assert client.post("/batches/1/start", data={"csrf": token, "mode": "explode"}).status_code == 400

    job = app_store.claim("w", 60, 5)
    assert job is not None
    r = client.post("/batches/1/delete", data={"csrf": token}, follow_redirects=False)
    assert flash(r) == "Stop the running jobs first"
    r = client.post("/batches/1/cancel", data={"csrf": token}, follow_redirects=False)
    assert flash(r) == "Cancelling 2 jobs"
    app_store.finish(job.id, "w", Status.NEEDS_ATTENTION, error="login failed")

    r = client.post(
        "/batches/1/start", data={"csrf": token, "mode": "run", "only_problems": "true"}, follow_redirects=False
    )
    assert flash(r) == "Queued 2 jobs"  # needs_attention + cancelled
    app_store.request_cancel(1)
    r = client.post("/batches/1/wipe", data={"csrf": token}, follow_redirects=False)
    assert flash(r) == "Stored passwords erased"
    assert not any(j.has_credentials for j in app_store.list_jobs(1))
    assert "erased" in client.get("/batches/1").text
    r = client.post("/batches/1/delete", data={"csrf": token}, follow_redirects=False)
    assert r.headers["location"] == "/"
    assert flash(r) == "Batch 1 deleted"
    assert client.get("/batches/1").status_code == 404
    assert client.get("/api/batches/1").status_code == 404


def test_job_pages(authed: tuple[TestClient, str], app_store: Store, settings: Settings) -> None:
    client, token = authed
    upload(client, token)
    job_id = app_store.list_jobs(1)[0].id
    page = client.get(f"/jobs/{job_id}")
    assert page.status_code == 200
    assert "anna@a.pl" in page.text
    r = client.post(f"/jobs/{job_id}/start", data={"csrf": token, "mode": "dry"}, follow_redirects=False)
    assert flash(r) == "Queued"
    r = client.post(f"/jobs/{job_id}/start", data={"csrf": token, "mode": "dry"}, follow_redirects=False)
    assert flash(r) == "This job cannot be queued now"
    r = client.post(f"/jobs/{job_id}/cancel", data={"csrf": token}, follow_redirects=False)
    assert flash(r) == "Cancelling"
    r = client.post(f"/jobs/{job_id}/cancel", data={"csrf": token}, follow_redirects=False)
    assert flash(r) == "Nothing to cancel"
    assert client.get(f"/api/jobs/{job_id}").json()["job"]["status"] == "cancelled"
    assert client.get(f"/jobs/{job_id}/log").status_code == 404
    settings.logs_dir.mkdir(parents=True, exist_ok=True)
    (settings.logs_dir / f"job-{job_id}.log").write_text("hello log")
    log = client.get(f"/jobs/{job_id}/log")
    assert log.text == "hello log"
    assert "attachment" in log.headers["content-disposition"]
    assert client.get("/jobs/9999").status_code == 404
    assert client.get("/jobs/abc").status_code == 400


def test_report_escapes_formulas(authed: tuple[TestClient, str]) -> None:
    client, token = authed
    upload(client, token)
    r = client.get("/batches/1/report.csv")
    assert r.status_code == 200
    rows = list(csv.reader(io.StringIO(r.text)))
    assert rows[0][0] == "line"
    sources = [row[1] for row in rows[1:]]
    assert any(s.startswith("'=cmd") for s in sources)
    assert "Secret" not in r.text


def test_cleanup_flow(authed: tuple[TestClient, str], app_store: Store) -> None:
    client, token = authed
    form = {
        "csrf": token,
        "name": "Old attachments",
        "host": "imap.a.pl",
        "before": "2024-01-01",
        "since": "",
        "min_size_kb": "500",
        "folders": "INBOX, Sent",
        "keep_eml_backup": "true",
    }
    r = client.post(
        "/cleanups",
        data=form,
        files={"file": ("c.csv", b"user,password\nanna@a.pl,pw\n", "text/csv")},
        follow_redirects=False,
    )
    assert r.status_code == 303
    batch = app_store.get_batch(1)
    assert batch is not None
    assert batch.options["min_size_kb"] == 500
    assert batch.options["folders"] == ["INBOX", "Sent"]
    page = client.get("/batches/1")
    assert "Preview" in page.text
    assert "0 attachments" in page.text
    assert "built-in method" not in page.text  # regression: j.items used to render dict.items()
    assert "2024-01-01" in page.text
    for bad, message in (({"before": "01.01.2024"}, "YYYY-MM-DD"), ({"since": "2025-01-01"}, "earlier than")):
        r = client.post(
            "/cleanups", data={**form, **bad}, files={"file": ("c.csv", b"user,password\na,b\n", "text/csv")}
        )
        assert message in r.text


def test_new_forms_and_templates(authed: tuple[TestClient, str]) -> None:
    client, _ = authed
    assert "Import mailboxes" in client.get("/migrations/new").text
    assert 'type="date"' in client.get("/cleanups/new").text
    t = client.get("/templates/migration.csv")
    assert t.text.startswith("src_user,src_password")
    assert client.get("/templates/cleanup.csv").text.startswith("user,password")
    assert client.get("/templates/other.csv").status_code == 404


def test_audit_page(authed: tuple[TestClient, str]) -> None:
    client, _ = authed
    page = client.get("/audit")
    assert "login.ok" in page.text


def test_dashboard_lists_batches(authed: tuple[TestClient, str]) -> None:
    client, token = authed
    upload(client, token)
    page = client.get("/")
    assert "Acme" in page.text
    assert "stored (encrypted)" in page.text


def test_internal_errors_do_not_leak(settings: Settings) -> None:
    class Broken(Store):
        def list_batches(self, limit: int = 100):  # type: ignore[no-untyped-def]
            raise RuntimeError("secret internals /etc/passwd")

    store = Broken(settings.db_path)
    app = create_app(settings, store=store, vault=Vault(KEY), resolver=public_resolver)
    client = TestClient(app, base_url="http://hub.test", raise_server_exceptions=False)
    r = client.get("/healthz")
    assert r.status_code == 500
    assert "secret internals" not in r.text
    assert "Internal error" in r.text


def test_dummy_hash_is_well_formed() -> None:
    """Unknown user names must cost a full scrypt run, like real ones (no user enumeration by timing)."""
    parts = DUMMY_HASH.split(":")
    assert parts[0] == "scrypt"
    assert len(base64.b64decode(parts[4])) == 16
    assert len(base64.b64decode(parts[5])) == 32
    assert verify_password("anything", DUMMY_HASH) is False


def test_invalid_input_is_not_reflected(authed: tuple[TestClient, str]) -> None:
    client, token = authed
    probe = "<script>probe-1234</script>"
    r = client.post("/batches/1/start", data={"csrf": token, "mode": "run", "only_problems": probe})
    assert r.status_code == 400
    assert "probe-1234" not in r.text
    r = client.post(
        "/cleanups",
        data={"csrf": token, "min_size_kb": probe, "before": "2024-01-01"},
        files={"file": ("c.csv", b"user,password\na,b\n", "text/csv")},
    )
    assert r.status_code == 400
    assert "probe-1234" not in r.text


def test_redirects_never_leave_the_app(authed: tuple[TestClient, str]) -> None:
    client, token = authed
    upload(client, token)
    for path in ("/batches/1/start", "/batches/1/cancel", "/batches/1/wipe"):
        r = client.post(path, data={"csrf": token, "mode": "check"}, follow_redirects=False)
        assert r.headers["location"] == "/batches/1"
    assert "msg=" not in r.headers["location"]
