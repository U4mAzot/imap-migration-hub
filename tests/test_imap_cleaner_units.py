from __future__ import annotations

import email
import email.policy
import imaplib
import socket
import ssl
from datetime import date
from email.message import EmailMessage
from pathlib import Path

import pytest

from imap_migration_hub.engines.cleaner import (
    build_search,
    decode_header_value,
    human_size,
    imap_date,
    is_attachment,
    safe_name,
    strip_attachments,
)
from imap_migration_hub.engines.imap import Folder, classify, decode_utf7, parse_fetch_meta, parse_list_line, quote
from imap_migration_hub.engines.pymigrate import map_folder_name
from imap_migration_hub.errors import EngineError
from imap_migration_hub.models import CleanOptions

# --------------------------------------------------------------------------- IMAP parsing


def test_decode_utf7() -> None:
    assert decode_utf7("Wys&AUI-ane") == "Wysłane"
    assert decode_utf7("Kosz") == "Kosz"
    assert decode_utf7("A&-B") == "A&B"
    assert decode_utf7("&A-") == "&A-"  # invalid base64 is left as is


def test_quote() -> None:
    assert quote('My "folder" \\ x') == '"My \\"folder\\" \\\\ x"'


@pytest.mark.parametrize(
    ("item", "name", "delimiter", "flags"),
    [
        (b'(\\HasNoChildren) "/" INBOX', "INBOX", "/", {"\\hasnochildren"}),
        (b'(\\HasNoChildren \\Sent) "." "Sent Items"', "Sent Items", ".", {"\\hasnochildren", "\\sent"}),
        (b"() NIL Archive", "Archive", None, set()),
        ((b'(\\Trash) "/" {4}', b"Kosz"), "Kosz", "/", {"\\trash"}),
        (b'(\\HasNoChildren) "/" "Quote\\"d"', 'Quote"d', "/", {"\\hasnochildren"}),
    ],
)
def test_parse_list_line(item: object, name: str, delimiter: str | None, flags: set[str]) -> None:
    folder = parse_list_line(item)  # type: ignore[arg-type]
    assert folder is not None
    assert folder.name == name
    assert folder.delimiter == delimiter
    assert folder.flags == flags


def test_parse_list_line_garbage() -> None:
    assert parse_list_line(None) is None
    assert parse_list_line(b"garbage") is None


def test_folder_properties() -> None:
    sent = Folder("Wys&AUI-ane", "/", frozenset({"\\sent", "\\haschildren"}))
    assert sent.special_use == "\\sent"
    assert sent.display == "Wysłane"
    assert sent.selectable
    assert not Folder("x", "/", frozenset({"\\noselect"})).selectable
    assert Folder("x", "/", frozenset()).special_use is None


def test_parse_fetch_meta_variants() -> None:
    data = [
        (
            b'1 (UID 10 RFC822.SIZE 1234 INTERNALDATE "01-Jan-2024 10:00:00 +0000" FLAGS (\\Seen \\Recent) '
            b"BODY[HEADER.FIELDS (MESSAGE-ID)] {30}",
            b"Message-ID: <a@b>\r\n\r\n",
        ),
        b")",
        (
            b'2 (UID 11 RFC822.SIZE 99 INTERNALDATE "02-Jan-2024 10:00:00 +0000" BODY[HEADER.FIELDS (MESSAGE-ID)] {2}',
            b"\r\n",
        ),
        b" FLAGS (\\Flagged))",  # FLAGS after the literal
        (b"3 (UID 12 BODY[HEADER.FIELDS (MESSAGE-ID)] {40}", b"Message-Id:\r\n <folded@id>\r\n\r\n"),
        b")",
        b"4 (UID 13 RFC822.SIZE 5 FLAGS ())",  # no literal at all
        b"5 (FLAGS (\\Seen))",  # unsolicited FETCH without UID is ignored
    ]
    metas = parse_fetch_meta(data)
    assert [m.uid for m in metas] == ["10", "11", "12", "13"]
    assert metas[0].flags == ("\\Seen",)  # \Recent cannot be set by APPEND
    assert metas[0].message_id == "<a@b>"
    assert metas[0].internal_date == '"01-Jan-2024 10:00:00 +0000"'
    assert metas[0].dedup_key == "mid:<a@b>"
    assert metas[1].flags == ("\\Flagged",)
    assert metas[1].message_id is None
    assert metas[1].dedup_key == 'size:99:"02-Jan-2024 10:00:00 +0000"'
    assert metas[2].message_id == "<folded@id>"
    assert metas[3].size == 5


@pytest.mark.parametrize(
    ("exc", "transient", "text"),
    [
        (imaplib.IMAP4.error("[AUTHENTICATIONFAILED] Invalid credentials"), False, "login failed"),
        (imaplib.IMAP4.error("LOGIN failed."), False, "login failed"),
        (imaplib.IMAP4.error("[OVERQUOTA] Quota exceeded"), False, "over quota"),
        (imaplib.IMAP4.error("SELECT failed: server busy"), True, "IMAP error"),
        (socket.gaierror("Name or service not known"), True, "cannot resolve"),
        (TimeoutError("timed out"), True, "connection problem"),
        (ConnectionResetError("reset"), True, "connection problem"),
        (ValueError("weird"), True, "unexpected"),
    ],
)
def test_classify(exc: BaseException, transient: bool, text: str) -> None:
    err = classify(exc, "source")
    assert err.transient is transient
    assert text in str(err)
    assert str(err).startswith("source:")


def test_classify_certificate_error_is_permanent() -> None:
    exc = ssl.SSLCertVerificationError(1, "verify failed")
    exc.verify_message = "self-signed certificate"
    err = classify(exc, "destination")
    assert not err.transient
    assert "not trusted" in str(err)
    same = EngineError("x", transient=True)
    assert classify(same, "y") is same


def test_map_folder_name() -> None:
    special = {"\\sent": "Wys&AUI-ane", "\\trash": "Kosz"}
    assert map_folder_name(Folder("inbox", "/", frozenset()), "/", special) == "INBOX"
    assert map_folder_name(Folder("Sent Items", ".", frozenset({"\\sent"})), "/", special) == "Wys&AUI-ane"
    assert map_folder_name(Folder("Projects.2024", ".", frozenset()), "/", special) == "Projects/2024"
    assert map_folder_name(Folder("a/b.c", ".", frozenset()), "/", {}) == "a_b/c"
    assert map_folder_name(Folder("Archive", "/", frozenset({"\\archive"})), "/", special) == "Archive"


# --------------------------------------------------------------------------- cleaner helpers


def test_helpers() -> None:
    assert imap_date(date(2024, 3, 5)) == "05-Mar-2024"
    assert human_size(10) == "10 B"
    assert human_size(2048) == "2.0 KB"
    assert human_size(5 * 1024**3) == "5.00 GB"
    assert decode_header_value("=?utf-8?b?WmHFvMOzxYLEhw==?=") == "Zażółć"
    assert decode_header_value(None) == ""


@pytest.mark.parametrize(
    "evil",
    ["../../etc/passwd", "..\\..\\windows\\system32", "/etc/shadow", "a\x00b", "con:", "....//x", ".", ""],
)
def test_safe_name_cannot_escape(evil: str, tmp_path: Path) -> None:
    name = safe_name(evil)
    assert "/" not in name
    assert "\\" not in name
    assert ".." not in name
    assert "\x00" not in name
    assert name
    assert (tmp_path / name).resolve().parent == tmp_path.resolve()


def test_build_search() -> None:
    assert build_search(CleanOptions(before="2024-01-01")) == ["UNDELETED", "BEFORE", "01-Jan-2024", "LARGER", "102400"]
    assert build_search(CleanOptions(before="2024-01-01", since="2023-06-01", min_size_kb=0)) == [
        "UNDELETED",
        "BEFORE",
        "01-Jan-2024",
        "SINCE",
        "01-Jun-2023",
    ]


def make_message(*, inline_logo: bool = False, legacy: bool = False, nested: bool = False) -> EmailMessage:
    msg = EmailMessage()
    msg["Subject"] = "Invoice"
    msg["From"] = "a@example.com"
    msg.set_content("Hello")
    msg.add_attachment(b"PDFDATA" * 100, maintype="application", subtype="pdf", filename="../../faktura.pdf")
    msg.add_attachment(b"PDFDATA2", maintype="application", subtype="pdf", filename="../../faktura.pdf")
    if inline_logo:
        msg.add_attachment(b"PNG", maintype="image", subtype="png", disposition="inline", cid="<logo>")
    if legacy:
        part = EmailMessage()
        part.set_content(b"ZIP", maintype="application", subtype="zip")
        del part["Content-Disposition"]
        part.set_param("name", "old.zip")
        msg.attach(part)
    if nested:
        inner = EmailMessage()
        inner["Subject"] = "fwd"
        inner.set_content("inner")
        inner.add_attachment(b"XLS", maintype="application", subtype="vnd.ms-excel", filename="t.xls")
        msg.attach(inner)
    return msg


def test_strip_attachments_archives_files(tmp_path: Path) -> None:
    msg = email.message_from_bytes(make_message(inline_logo=True).as_bytes(), policy=email.policy.compat32)
    archive = tmp_path / "anna" / "INBOX" / "msg1"
    removed = strip_attachments(msg, include_inline=False, archive=archive, archive_root=tmp_path)
    assert [name for name, _ in removed] == ["../../faktura.pdf", "../../faktura.pdf"]
    files = sorted(p.name for p in archive.iterdir())
    assert files == ["___faktura.pdf", "___faktura_2.pdf"]  # traversal neutralised, names de-duplicated
    assert (archive / "___faktura.pdf").read_bytes() == b"PDFDATA" * 100
    assert (archive / "___faktura.pdf").stat().st_mode & 0o777 == 0o600  # confidential: owner only
    assert archive.stat().st_mode & 0o777 == 0o700
    text = msg.as_string()
    assert "PDFDATA" not in text
    notes = [p.get_payload(decode=True).decode() for p in msg.walk() if p.get_content_type() == "text/plain"]
    assert any("Archive: anna/INBOX/msg1/___faktura.pdf" in n for n in notes)
    assert msg["X-Attachments-Archived"].startswith("2;")
    assert "logo" in text or "PNG" in text or "image/png" in text  # inline image kept


def test_strip_inline_and_legacy_and_nested() -> None:
    msg = email.message_from_bytes(
        make_message(inline_logo=True, legacy=True, nested=True).as_bytes(), policy=email.policy.compat32
    )
    removed = strip_attachments(msg, include_inline=True, archive=None, archive_root=None)
    names = [n for n, _ in removed]
    assert "old.zip" in names
    assert "t.xls" in names
    assert any(n.startswith("unnamed.png") for n in names)
    notes = [p.get_payload(decode=True).decode() for p in msg.walk() if p.get_content_type() == "text/plain"]
    assert not any("Archive:" in n for n in notes)  # preview mode: nothing written


def test_single_part_message_untouched() -> None:
    msg = email.message_from_bytes(b"Subject: x\r\n\r\nbody", policy=email.policy.compat32)
    assert strip_attachments(msg, include_inline=True, archive=None, archive_root=None) == []
    assert "X-Attachments-Archived" not in msg


def test_is_attachment_text_parts_kept() -> None:
    msg = EmailMessage()
    msg.set_content("x")
    assert not is_attachment(msg)
