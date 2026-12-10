"""Engines against real IMAP servers (pymap, in-memory, STARTTLS with a self-signed certificate)."""

from __future__ import annotations

import email
import email.policy
import imaplib
import time
from collections.abc import Callable
from email.message import EmailMessage
from pathlib import Path

import pytest

from imap_migration_hub.engines.base import RunContext
from imap_migration_hub.engines.cleaner import CleanerEngine
from imap_migration_hub.engines.imap import ImapClient
from imap_migration_hub.engines.pymigrate import PythonMigrationEngine
from imap_migration_hub.errors import CancelledError, EngineError
from imap_migration_hub.models import CleanOptions, Endpoint, Mode, Progress, Security

from .conftest import ImapServer


def ctx_for(
    tmp_path: Path, mode: Mode, *, verify_tls: bool = False, stop: Callable[[], bool] = lambda: False
) -> tuple[RunContext, list[str]]:
    work = tmp_path / f"work-{time.monotonic_ns()}"
    work.mkdir()
    lines: list[str] = []
    return (
        RunContext(
            job_id=1,
            mode=mode,
            work_dir=work,
            log=lines.append,
            report=lambda p: None,
            should_stop=stop,
            timeout_seconds=60,
            verify_tls=verify_tls,
            io_timeout=10,
        ),
        lines,
    )


def count(server: ImapServer, folder: str = "INBOX") -> int:
    conn = server.client()
    try:
        typ, data = conn.select(f'"{folder}"', readonly=True)
        return int(data[0]) if typ == "OK" else -1
    finally:
        conn.logout()


def message_ids(server: ImapServer, folder: str = "INBOX") -> list[str]:
    conn = server.client()
    try:
        conn.select(f'"{folder}"', readonly=True)
        _, data = conn.uid("FETCH", "1:*", "(BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)])")
        return sorted(item[1].decode().strip() for item in data if isinstance(item, tuple))
    finally:
        conn.logout()


def append(server: ImapServer, folder: str, msg: EmailMessage, flags: str = "(\\Seen)") -> None:
    conn = server.client()
    try:
        conn.create(f'"{folder}"')
        typ, _ = conn.append(f'"{folder}"', flags, imaplib.Time2Internaldate(1_600_000_000), msg.as_bytes())
        assert typ == "OK"
    finally:
        conn.logout()


def mail(subject: str, *, attachment: bytes | None = None, mid: str | None = None) -> EmailMessage:
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = "boss@example.com"
    msg["To"] = "anna@example.com"
    msg["Message-ID"] = mid or f"<{subject.replace(' ', '.')}@example.com>"
    msg["Date"] = "Mon, 01 Jan 2018 10:00:00 +0000"
    msg.set_content(f"Body of {subject}")
    if attachment is not None:
        msg.add_attachment(attachment, maintype="application", subtype="pdf", filename=f"{subject}.pdf")
    return msg


@pytest.fixture
def pair(imap_server: Callable[..., ImapServer]) -> tuple[ImapServer, ImapServer]:
    src = imap_server(user="old@example.com", password="old-pass")
    dst = imap_server(user="new@example.com", password="new-pass")
    for i in range(5):
        append(src, "INBOX", mail(f"inbox {i}"))
    append(src, "Projekty", mail("project plan"))
    append(src, "Projekty", mail("no id", mid=" "))
    return src, dst


def test_check_mode(tmp_path: Path, pair: tuple[ImapServer, ImapServer]) -> None:
    src, dst = pair
    ctx, _lines = ctx_for(tmp_path, Mode.CHECK)
    result = PythonMigrationEngine().migrate(src.endpoint(), dst.endpoint(), ctx)
    assert result.note == "login OK on both mailboxes"
    assert count(dst) == 0


def test_dry_run_changes_nothing(tmp_path: Path, pair: tuple[ImapServer, ImapServer]) -> None:
    src, dst = pair
    ctx, lines = ctx_for(tmp_path, Mode.DRY)
    result = PythonMigrationEngine().migrate(src.endpoint(), dst.endpoint(), ctx)
    assert result.done == 7
    assert result.total == 7
    assert count(dst) == 0
    assert count(dst, "Projekty") == -1  # folder not created
    assert any("dry run" in line for line in lines)


def test_migration_is_complete_and_idempotent(tmp_path: Path, pair: tuple[ImapServer, ImapServer]) -> None:
    src, dst = pair
    append(dst, "INBOX", mail("inbox 0"))  # already migrated earlier
    ctx, _ = ctx_for(tmp_path, Mode.RUN)
    first = PythonMigrationEngine().migrate(src.endpoint(), dst.endpoint(), ctx)
    assert first.done == 6
    assert first.skipped == 1
    assert message_ids(dst) == message_ids(src)
    assert count(dst, "Projekty") == 2

    conn = dst.client()  # flags and internal date preserved
    conn.select("INBOX", readonly=True)
    _, data = conn.uid("FETCH", "1:*", "(FLAGS INTERNALDATE)")
    conn.logout()
    assert all(b"\\Seen" in item for item in data if isinstance(item, bytes))
    assert all(b"13-Sep-2020" in item for item in data if isinstance(item, bytes))

    ctx2, _ = ctx_for(tmp_path, Mode.RUN)
    second = PythonMigrationEngine().migrate(src.endpoint(), dst.endpoint(), ctx2)  # a retry copies nothing twice
    assert second.done == 0
    assert second.skipped == 7
    assert count(dst) == 5


def test_wrong_password_is_permanent(tmp_path: Path, pair: tuple[ImapServer, ImapServer]) -> None:
    src, dst = pair
    ctx, _ = ctx_for(tmp_path, Mode.CHECK)
    with pytest.raises(EngineError, match="destination: login failed") as info:
        PythonMigrationEngine().migrate(src.endpoint(), dst.endpoint(password="wrong"), ctx)
    assert not info.value.transient


def test_untrusted_certificate_is_rejected(tmp_path: Path, pair: tuple[ImapServer, ImapServer]) -> None:
    src, dst = pair
    ctx, _ = ctx_for(tmp_path, Mode.CHECK, verify_tls=True)
    with pytest.raises(EngineError, match="not trusted") as info:
        PythonMigrationEngine().migrate(src.endpoint(), dst.endpoint(), ctx)
    assert not info.value.transient


def test_connection_refused_is_transient(tmp_path: Path) -> None:
    ctx, _ = ctx_for(tmp_path, Mode.CHECK)
    dead = Endpoint("localhost", 1, Security.SSL, "a", "b")
    with pytest.raises(EngineError, match="connection problem") as info:
        PythonMigrationEngine().migrate(dead, dead, ctx)
    assert info.value.transient


def test_cancel_during_migration(tmp_path: Path, pair: tuple[ImapServer, ImapServer]) -> None:
    src, dst = pair
    ctx, _ = ctx_for(tmp_path, Mode.RUN, stop=lambda: True)
    with pytest.raises(CancelledError):
        PythonMigrationEngine().migrate(src.endpoint(), dst.endpoint(), ctx)


# --------------------------------------------------------------------------- attachment clean-up


@pytest.fixture
def mailbox(imap_server: Callable[..., ImapServer]) -> ImapServer:
    server = imap_server(user="anna@example.com", password="pass")
    append(server, "INBOX", mail("big invoice", attachment=b"%PDF-1.4 " + b"x" * 300_000))
    append(server, "INBOX", mail("small note"))
    append(server, "Archiwum", mail("old contract", attachment=b"%PDF-1.4 " + b"y" * 200_000))
    return server


def options(**kw: object) -> CleanOptions:
    return CleanOptions(before="2030-01-01", min_size_kb=kw.pop("min_size_kb", 10), **kw)  # type: ignore[arg-type]


def test_cleanup_preview(tmp_path: Path, mailbox: ImapServer) -> None:
    ctx, lines = ctx_for(tmp_path, Mode.DRY)
    archive = tmp_path / "archive"
    result = CleanerEngine().clean(mailbox.endpoint(), options(), archive, ctx)
    assert result.changed == 1
    assert result.items == 1
    assert result.bytes > 290_000
    assert not archive.exists()  # preview writes nothing
    assert any("preview" in line for line in lines)


def test_cleanup_apply(tmp_path: Path, mailbox: ImapServer) -> None:
    archive = tmp_path / "archive"
    archive.mkdir()
    ctx, _ = ctx_for(tmp_path, Mode.RUN)
    result = CleanerEngine().clean(mailbox.endpoint(), options(all_folders=True), archive, ctx)
    assert result.changed == 2
    assert result.items == 2
    pdfs = sorted(archive.rglob("*.pdf"), key=lambda p: p.name)
    assert [p.name for p in pdfs] == ["big invoice.pdf", "old contract.pdf"]
    assert pdfs[0].read_bytes().startswith(b"%PDF-1.4")
    assert len(list(archive.rglob("original.eml"))) == 2
    assert pdfs[0].parent.parts[-3] == "anna@example.com"

    conn = mailbox.client()
    conn.select("INBOX", readonly=True)
    _, data = conn.uid("FETCH", "1:*", "(RFC822.SIZE BODY.PEEK[])")
    conn.logout()
    bodies = [item[1] for item in data if isinstance(item, tuple)]
    assert len(bodies) == 2  # original deleted, cleaned copy added, small note untouched
    cleaned = next(b for b in bodies if b"big invoice" in b)
    assert len(cleaned) < 10_000
    msg = email.message_from_bytes(cleaned, policy=email.policy.compat32)
    assert msg["X-Attachments-Archived"].startswith("1;")
    notes = [p.get_payload(decode=True).decode() for p in msg.walk() if p.get_content_type() == "text/plain"]
    assert any("Archive: anna@example.com/INBOX/" in n for n in notes)

    ctx2, _ = ctx_for(tmp_path, Mode.RUN)  # second run finds nothing left to do
    assert CleanerEngine().clean(mailbox.endpoint(), options(all_folders=True), archive, ctx2).changed == 0


def test_cleanup_without_mounted_archive(tmp_path: Path, mailbox: ImapServer) -> None:
    ctx, _ = ctx_for(tmp_path, Mode.RUN)
    with pytest.raises(EngineError, match="not mounted") as info:
        CleanerEngine().clean(mailbox.endpoint(), options(), tmp_path / "missing", ctx)
    assert not info.value.transient


def test_cleanup_archive_write_failure_keeps_message(tmp_path: Path, mailbox: ImapServer) -> None:
    archive = tmp_path / "archive"
    archive.mkdir()
    (archive / "anna@example.com").write_text("a file where a folder should be")
    ctx, lines = ctx_for(tmp_path, Mode.RUN)
    result = CleanerEngine().clean(mailbox.endpoint(), options(), archive, ctx)
    assert result.errors == 1
    assert result.changed == 0
    assert count(mailbox) == 2
    assert any("message left untouched" in line for line in lines)


def test_cleanup_check_and_gmail(tmp_path: Path, mailbox: ImapServer) -> None:
    ctx, _ = ctx_for(tmp_path, Mode.CHECK)
    assert CleanerEngine().clean(mailbox.endpoint(), options(), tmp_path, ctx).note == "login OK"
    gmail = Endpoint("imap.gmail.com", 993, Security.SSL, "a", "b")
    with pytest.raises(EngineError, match="Gmail"):
        CleanerEngine().clean(gmail, options(), tmp_path, ctx)


def test_client_helpers(mailbox: ImapServer) -> None:
    client = ImapClient.connect(mailbox.endpoint(), verify_tls=False, timeout=10, label="x")
    try:
        names = {f.name for f in client.list_folders()}
        assert {"INBOX", "Archiwum"} <= names
        client.create("Archiwum")  # already exists: no error
        client.select("INBOX", readonly=False)
        uid = client.search("ALL")[0]
        assert client.fetch_body(uid)
        with pytest.raises(EngineError, match="has no body"):
            client.fetch_body("999999")
        with pytest.raises(EngineError, match="SELECT"):
            client.select("Does-Not-Exist", readonly=True)
    finally:
        client.close()
    client.close()  # closing twice is harmless


def test_progress_percent() -> None:
    assert Progress(total=10, done=4, skipped=1).percent == 50
    assert Progress().percent is None
