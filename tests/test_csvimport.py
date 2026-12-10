from __future__ import annotations

import pytest

from imap_migration_hub.csvimport import EgressPolicy, EndpointDefaults, decode_upload, parse_csv
from imap_migration_hub.errors import CsvImportError
from imap_migration_hub.models import JobKind, Security

from .conftest import public_resolver

POLICY = EgressPolicy(allowed_ports=(143, 993), allow_private=False, resolver=public_resolver)
HEADER = "src_user,src_password,dst_user,dst_password,src_host,dst_host\n"


def migrate(text: str | bytes, **kw: object):  # type: ignore[no-untyped-def]
    data = text.encode() if isinstance(text, str) else text
    return parse_csv(data, JobKind.MIGRATE, kw.pop("policy", POLICY), max_rows=kw.pop("max_rows", 100), **kw)  # type: ignore[arg-type]


def test_basic_row() -> None:
    result = migrate(HEADER + "anna@a.pl,old pass ,anna@b.pl,new,imap.a.pl,imap.b.pl\n")
    assert len(result.valid) == 1
    row = result.valid[0]
    assert row.line == 2
    assert row.source is not None
    assert row.target is not None
    assert row.source.host == "imap.a.pl"
    assert row.source.port == 993
    assert row.source.security is Security.SSL
    assert row.source.password == "old pass "  # spaces in passwords are kept
    assert row.target.user == "anna@b.pl"


@pytest.mark.parametrize("sep", [";", "\t"])
def test_other_separators(sep: str) -> None:
    text = HEADER.replace(",", sep) + sep.join(["a@a.pl", "p1", "a@b.pl", "p2", "imap.a.pl", "imap.b.pl"]) + "\n"
    assert len(migrate(text).valid) == 1


def test_windows_1250_and_bom() -> None:
    polish = (HEADER + "zażółć@a.pl,hasło,x@b.pl,p,imap.a.pl,imap.b.pl\n").encode("cp1250")
    assert migrate(polish).valid[0].source.user == "zażółć@a.pl"  # type: ignore[union-attr]
    bom = ("﻿" + HEADER + "a@a.pl,p,a@b.pl,p,imap.a.pl,imap.b.pl\n").encode("utf-8")
    assert len(migrate(bom).valid) == 1


def test_undecodable() -> None:
    with pytest.raises(CsvImportError, match="neither UTF-8"):
        decode_upload(b"\x81\x81\x98")


def test_aliases_and_defaults() -> None:
    text = "Source User;Source Password;Destination User;Destination Password;dst_port;dst_security\n"
    text += "a@a.pl;p1;a@b.pl;p2;143;starttls\n"
    result = migrate(
        text,
        source_defaults=EndpointDefaults(host="mail.old.pl"),
        target_defaults=EndpointDefaults(host="outlook.office365.com"),
    )
    row = result.valid[0]
    assert row.source.host == "mail.old.pl"  # type: ignore[union-attr]
    assert row.target.host == "outlook.office365.com"  # type: ignore[union-attr]
    assert row.target.port == 143  # type: ignore[union-attr]
    assert row.target.security is Security.STARTTLS  # type: ignore[union-attr]


def test_default_port_follows_security() -> None:
    result = migrate(
        "src_user,src_password,dst_user,dst_password\na,p,b,p\n",
        source_defaults=EndpointDefaults(host="imap.a.pl", security=Security.STARTTLS),
        target_defaults=EndpointDefaults(host="imap.b.pl", port=993),
    )
    assert result.valid[0].source.port == 143  # type: ignore[union-attr]
    assert result.valid[0].target.port == 993  # type: ignore[union-attr]


def test_row_errors_are_reported_and_passwords_dropped() -> None:
    text = HEADER + "\n".join(
        [
            "a@a.pl,,a@b.pl,p,imap.a.pl,imap.b.pl",  # missing password
            "b@a.pl,p,b@b.pl,p,imap.a.pl,",  # missing host, no default
            "c@a.pl,p,c@b.pl,p,bad host,imap.b.pl",  # invalid host
            "d@a.pl,p,d@a.pl,p,imap.a.pl,imap.a.pl",  # same mailbox
            "e@a.pl,p,e@b.pl,p,imap.a.pl,imap.b.pl,extra",  # too many values
        ]
    )
    result = migrate(text + "\n")
    assert not result.valid
    errors = [" ".join(r.errors) for r in result.invalid]
    assert "source: password is missing" in errors[0]
    assert "destination: host is missing" in errors[1]
    assert "invalid host" in errors[2]
    assert "same mailbox" in errors[3]
    assert "more values than columns" in errors[4]
    assert all(r.source is None and r.target is None for r in result.invalid)


def test_port_and_security_validation() -> None:
    text = "src_user,src_password,dst_user,dst_password,src_host,dst_host,src_port,dst_security\n"
    text += "a,p,b,p,imap.a.pl,imap.b.pl,99999,ssl\n"
    text += "a2,p,b2,p,imap.a.pl,imap.b.pl,993,plain\n"
    text += "a3,p,b3,p,imap.a.pl,imap.b.pl,25,ssl\n"
    result = migrate(text)
    assert "invalid port" in result.invalid[0].errors[0]
    assert "ssl or starttls" in result.invalid[1].errors[0]
    assert "port 25 is not allowed" in result.invalid[2].errors[0]


def test_private_destination_rejected() -> None:
    policy = EgressPolicy(allowed_ports=(993,), allow_private=False, resolver=lambda h, p: ["169.254.169.254"])
    result = migrate(HEADER + "a,p,b,p,metadata.example.com,imap.b.pl\n", policy=policy)
    assert "private or reserved" in result.invalid[0].errors[0]


def test_line_break_in_password_rejected() -> None:
    result = migrate(HEADER + 'a,"line1\nline2",b,p,imap.a.pl,imap.b.pl\n')
    assert "line break" in result.invalid[0].errors[0]


def test_too_long_values() -> None:
    result = migrate(HEADER + f"{'u' * 400},p,b,p,imap.a.pl,imap.b.pl\n")
    assert "user is too long" in result.invalid[0].errors[0]


def test_duplicates() -> None:
    row = "a@a.pl,p,a@b.pl,p,imap.a.pl,imap.b.pl\n"
    result = migrate(HEADER + row + row.replace("a@a.pl", "A@A.PL"))
    assert len(result.valid) == 1
    assert "duplicate of line 2" in result.invalid[0].errors[0]


def test_blank_lines_skipped() -> None:
    result = migrate(HEADER + "\n,,,,,\na,p,b,p,imap.a.pl,imap.b.pl\n\n")
    assert len(result.rows) == 1


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("", "empty"),
        ("   \n", "empty"),
        ("only_one_column\nx\n", "separator"),
        ("src_user,dst_user\na,b\n", "missing column"),
        (HEADER, "no data rows"),
    ],
)
def test_file_level_errors(text: str, message: str) -> None:
    with pytest.raises(CsvImportError, match=message):
        migrate(text)


def test_row_limit() -> None:
    rows = "".join(f"u{i},p,v{i},p,imap.a.pl,imap.b.pl\n" for i in range(3))
    with pytest.raises(CsvImportError, match="too many rows"):
        migrate(HEADER + rows, max_rows=2)


def test_cleanup_csv() -> None:
    result = parse_csv(
        b"email,haslo\nanna@a.pl,pass\n",
        JobKind.CLEAN,
        POLICY,
        max_rows=10,
        source_defaults=EndpointDefaults(host="imap.a.pl"),
    )
    assert result.valid[0].source.user == "anna@a.pl"  # type: ignore[union-attr]
    assert result.valid[0].target is None
    with pytest.raises(CsvImportError, match="missing column"):
        parse_csv(b"login,host\nx,imap.a.pl\n", JobKind.CLEAN, POLICY, max_rows=10)


def test_host_checked_once_per_host() -> None:
    calls: list[str] = []

    def counting(host: str, port: int) -> list[str]:
        calls.append(host)
        return ["93.184.216.34"]

    policy = EgressPolicy(allowed_ports=(993,), allow_private=False, resolver=counting)
    rows = "".join(f"u{i},p,v{i},p,imap.a.pl,imap.b.pl\n" for i in range(20))
    assert len(migrate(HEADER + rows, policy=policy).valid) == 20
    assert sorted(calls) == ["imap.a.pl", "imap.b.pl"]
