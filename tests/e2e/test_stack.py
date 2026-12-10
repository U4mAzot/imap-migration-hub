"""End-to-end test of the running Docker stack (CI only).

Needs: E2E_BASE_URL, E2E_ADMIN_PASSWORD, E2E_IMAP_PORT (GreenMail plain IMAP published on 127.0.0.1)
and optionally E2E_ARCHIVE_DIR (host path of the archive volume) and E2E_SESSION_FILE (where the
session cookie is written for the authenticated OWASP ZAP scan that runs afterwards).
"""

from __future__ import annotations

import imaplib
import os
import re
import time
from collections.abc import Iterator
from email.message import EmailMessage
from pathlib import Path
from typing import Any

import httpx
import pytest

pytestmark = pytest.mark.e2e

BASE_URL = os.environ.get("E2E_BASE_URL", "")
IMAP_PORT = int(os.environ.get("E2E_IMAP_PORT", "3143"))
SERVER = os.environ.get("E2E_MAIL_HOST", "greenmail")  # as seen from the containers
SERVER_PORT = os.environ.get("E2E_MAIL_PORT", "3993")
# Caddy's internal root CA, copied out of the container by the workflow; TLS is verified, not skipped.
VERIFY: str | bool = os.environ.get("E2E_CA_BUNDLE") or True
CSRF = re.compile(r'name="csrf" value="([^"]+)"')

if not BASE_URL:
    pytest.skip("E2E_BASE_URL not set (end-to-end tests run in CI against the Docker stack)", allow_module_level=True)


def imap(user: str, password: str) -> imaplib.IMAP4:
    conn = imaplib.IMAP4("127.0.0.1", IMAP_PORT, timeout=20)
    conn.login(user, password)
    return conn


def message(subject: str, attachment: int = 0) -> bytes:
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = "boss@example.com"
    msg["To"] = "old@example.com"
    msg["Message-ID"] = f"<{subject.replace(' ', '-')}@e2e.example.com>"
    msg.set_content(f"Body of {subject}")
    if attachment:
        msg.add_attachment(
            b"%PDF-1.4 " + b"z" * attachment, maintype="application", subtype="pdf", filename=f"{subject}.pdf"
        )
    return msg.as_bytes()


def folder_size(user: str, password: str, folder: str) -> int:
    conn = imap(user, password)
    try:
        typ, data = conn.select(f'"{folder}"', readonly=True)
        return int(data[0]) if typ == "OK" else -1
    finally:
        conn.logout()


@pytest.fixture(scope="module")
def seeded() -> None:
    conn = imap("old", "old-pass")
    try:
        for i in range(5):
            conn.append("INBOX", "(\\Seen)", imaplib.Time2Internaldate(1_600_000_000), message(f"inbox {i}"))
        conn.create("Projekty")
        conn.append("Projekty", None, imaplib.Time2Internaldate(1_600_000_000), message("plan", 400_000))
        conn.append("Projekty", None, imaplib.Time2Internaldate(1_600_000_000), message("notes"))
    finally:
        conn.logout()


@pytest.fixture(scope="module")
def client(seeded: None) -> Iterator[httpx.Client]:
    with httpx.Client(base_url=BASE_URL, verify=VERIFY, timeout=30) as c:
        page = c.get("/login")
        token = CSRF.search(page.text).group(1)  # type: ignore[union-attr]
        r = c.post("/login", data={"username": "admin", "password": os.environ["E2E_ADMIN_PASSWORD"], "csrf": token})
        assert r.status_code == 303, r.text
        session_file = os.environ.get("E2E_SESSION_FILE")
        if session_file:
            Path(session_file).write_text(c.cookies["imh_session"])
        yield c


def csrf(client: httpx.Client) -> str:
    return CSRF.search(client.get("/").text).group(1)  # type: ignore[union-attr]


def wait(client: httpx.Client, batch_id: int, timeout: float = 240) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        data = client.get(f"/api/batches/{batch_id}").json()
        if data["batch"]["active"] == 0:
            return data
        time.sleep(2)
    raise AssertionError(f"batch {batch_id} did not finish: {data}")


def start(client: httpx.Client, batch_id: int, mode: str) -> dict[str, Any]:
    r = client.post(f"/batches/{batch_id}/start", data={"csrf": csrf(client), "mode": mode})
    assert r.status_code == 303
    return wait(client, batch_id)


def by_line(data: dict[str, Any]) -> dict[int, dict[str, Any]]:
    return {job["line"]: job for job in data["jobs"]}


def test_https_and_headers(client: httpx.Client) -> None:
    r = client.get("/login")
    assert r.url.scheme == "https"
    assert "max-age=31536000" in r.headers["strict-transport-security"]
    assert "server" not in r.headers


def test_migration_with_imapsync(client: httpx.Client) -> None:
    csv = "src_user,src_password,dst_user,dst_password\nold,old-pass,new,new-pass\nclean,WRONG-pass,new,new-pass\n"
    r = client.post(
        "/migrations",
        data={
            "csrf": csrf(client),
            "name": "e2e",
            "src_host": SERVER,
            "src_port": SERVER_PORT,
            "src_security": "ssl",
            "dst_host": SERVER,
            "dst_port": SERVER_PORT,
            "dst_security": "ssl",
        },
        files={"file": ("users.csv", csv.encode(), "text/csv")},
    )
    assert r.status_code == 303, r.text
    batch_id = int(r.headers["location"].split("/")[2])

    jobs = by_line(start(client, batch_id, "check"))
    assert jobs[2]["status"] == "done", jobs[2]
    assert jobs[2]["engine"] == "imapsync"
    assert jobs[3]["status"] == "needs_attention", jobs[3]  # wrong password: not retried
    assert "login failed" in jobs[3]["error"]

    jobs = by_line(start(client, batch_id, "dry"))
    assert jobs[2]["status"] == "done"
    assert folder_size("new", "new-pass", "INBOX") == 0  # dry run changes nothing

    jobs = by_line(start(client, batch_id, "run"))
    assert jobs[2]["status"] == "done", jobs[2]
    assert jobs[2]["has_credentials"] is False  # erased after the successful migration
    assert folder_size("new", "new-pass", "INBOX") == 5
    assert folder_size("new", "new-pass", "Projekty") == 2

    log = client.get(f"/jobs/{jobs[2]['id']}/log").text
    assert "old-pass" not in log
    assert "new-pass" not in log
    report = client.get(f"/batches/{batch_id}/report.csv").text
    assert "Done" in report


def test_attachment_cleanup(client: httpx.Client) -> None:
    r = client.post(
        "/cleanups",
        data={
            "csrf": csrf(client),
            "name": "e2e clean",
            "host": SERVER,
            "port": SERVER_PORT,
            "security": "ssl",
            "before": "2035-01-01",
            "min_size_kb": "50",
            "folders": "INBOX",
            "all_folders": "true",
            "keep_eml_backup": "true",
        },
        files={"file": ("c.csv", b"user,password\nnew,new-pass\n", "text/csv")},
    )
    assert r.status_code == 303, r.text
    batch_id = int(r.headers["location"].split("/")[2])
    preview = by_line(start(client, batch_id, "dry"))[2]
    assert preview["status"] == "done", preview
    assert preview["attachments"] == 1
    done = by_line(start(client, batch_id, "run"))[2]
    assert done["status"] == "done", done
    assert done["attachments"] == 1
    assert folder_size("new", "new-pass", "Projekty") == 2  # cleaned copy replaced the original
    archive = os.environ.get("E2E_ARCHIVE_DIR")
    if archive:
        files = [p.name for p in Path(archive).rglob("*") if p.is_file()]
        assert "plan.pdf" in files
        assert "original.eml" in files


def test_csrf_and_auth_enforced_on_the_stack(client: httpx.Client) -> None:
    assert client.post("/batches/1/wipe", data={"csrf": "forged"}).status_code == 403
    with httpx.Client(base_url=BASE_URL, verify=VERIFY) as anonymous:
        assert anonymous.get("/api/batches/1").status_code == 401
        assert anonymous.get("/", follow_redirects=False).status_code == 303
