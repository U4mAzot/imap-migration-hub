"""A small, typed wrapper around imaplib with error classification.

Errors are split into transient (network, timeouts, server busy: worth retrying) and permanent
(wrong password, certificate problems, quota: a human has to look).
"""

from __future__ import annotations

import base64
import imaplib
import re
import socket
import ssl
from collections.abc import Iterator, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass

from imap_migration_hub.errors import EngineError
from imap_migration_hub.models import Endpoint, Security

SPECIAL_USE = ("\\sent", "\\trash", "\\junk", "\\drafts", "\\archive", "\\all", "\\flagged")
LIST_RE = re.compile(r'\((?P<flags>[^)]*)\) (?P<delimiter>"(?:[^"\\]|\\.)*"|NIL) (?P<name>.+)$')
AUTH_HINTS = ("authenticationfailed", "authentication failed", "invalid credentials", "login failed", "[auth")
QUOTA_HINTS = ("overquota", "over quota", "quota exceeded", "[limit]")
FETCH_CHUNK = 200


@dataclass(frozen=True)
class Folder:
    name: str  # raw (modified UTF-7) name as the server knows it
    delimiter: str | None
    flags: frozenset[str]

    @property
    def special_use(self) -> str | None:
        for flag in SPECIAL_USE:
            if flag in self.flags:
                return flag
        return None

    @property
    def selectable(self) -> bool:
        return "\\noselect" not in self.flags and "\\nonexistent" not in self.flags

    @property
    def display(self) -> str:
        return decode_utf7(self.name)


@dataclass(frozen=True)
class MessageMeta:
    uid: str
    size: int
    internal_date: str | None  # already quoted for APPEND, e.g. '"01-Jan-2024 10:00:00 +0000"'
    flags: tuple[str, ...]
    message_id: str | None

    @property
    def dedup_key(self) -> str:
        if self.message_id:
            return "mid:" + self.message_id
        return f"size:{self.size}:{self.internal_date}"


# --------------------------------------------------------------------------- helpers


def decode_utf7(name: str) -> str:
    """IMAP folder names use modified UTF-7, e.g. 'Wys&AUI-ane' -> 'Wysłane'."""

    def replace(match: re.Match[str]) -> str:
        chunk = match.group(1)
        if not chunk:
            return "&"
        b64 = chunk.replace(",", "/")
        b64 += "=" * (-len(b64) % 4)
        try:
            return base64.b64decode(b64).decode("utf-16-be")
        except (ValueError, UnicodeDecodeError):
            return match.group(0)

    return re.sub(r"&([^-]*)-", replace, name)


def quote(name: str) -> str:
    return '"' + name.replace("\\", "\\\\").replace('"', '\\"') + '"'


def parse_list_line(item: bytes | tuple[bytes, bytes] | None) -> Folder | None:
    if item is None:
        return None
    if isinstance(item, tuple):  # name sent as a literal {n}
        line = re.sub(rb"\{\d+\}$", b"", item[0]) + quote(item[1].decode("utf-8", "replace")).encode()
    else:
        line = item
    text = line.decode("utf-8", errors="replace")
    match = LIST_RE.match(text)
    if not match:
        return None
    raw_delim = match["delimiter"]
    delimiter = None if raw_delim == "NIL" else raw_delim[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    name = match["name"].strip()
    if name.startswith('"') and name.endswith('"'):
        name = name[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    flags = frozenset(f.lower() for f in match["flags"].split())
    return Folder(name=name, delimiter=delimiter, flags=flags)


_MID_RE = re.compile(rb"^message-id:\s*(.+?)\s*$", re.IGNORECASE | re.MULTILINE)
_UID_RE = re.compile(rb"\bUID (\d+)")
_SIZE_RE = re.compile(rb"\bRFC822\.SIZE (\d+)")
_DATE_RE = re.compile(rb'\bINTERNALDATE "([^"]+)"')


_RESPONSE_START = re.compile(rb"^\d+ \(")


def _meta_from(meta: bytes, header: bytes) -> MessageMeta | None:
    uid = _UID_RE.search(meta)
    if not uid:
        return None
    size = _SIZE_RE.search(meta)
    date = _DATE_RE.search(meta)
    mid = _MID_RE.search(header.replace(b"\r\n ", b" ").replace(b"\r\n\t", b" "))
    flags = tuple(f.decode() for f in imaplib.ParseFlags(meta) if f.lower() != b"\\recent")
    return MessageMeta(
        uid=uid.group(1).decode(),
        size=int(size.group(1)) if size else 0,
        internal_date='"' + date.group(1).decode() + '"' if date else None,
        flags=flags,
        message_id=mid.group(1).decode("utf-8", "replace").strip() if mid else None,
    )


def parse_fetch_meta(data: Sequence[object]) -> list[MessageMeta]:
    """Parse `UID FETCH (UID RFC822.SIZE INTERNALDATE FLAGS BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)])`.

    imaplib returns `(prefix, literal)` tuples followed by closing fragments such as `b')'` or
    `b' FLAGS (\\Seen))'` - some servers send FLAGS after the literal.
    """
    result: list[MessageMeta] = []
    current: list[bytes] | None = None  # [meta, header]

    def flush() -> None:
        if current is not None:
            parsed = _meta_from(current[0], current[1])
            if parsed:
                result.append(parsed)

    for item in data:
        if isinstance(item, tuple) and len(item) == 2 and isinstance(item[0], bytes):
            flush()
            current = [item[0], item[1] if isinstance(item[1], bytes) else b""]
        elif isinstance(item, bytes):
            if _RESPONSE_START.match(item):
                flush()
                current = [item, b""]
            elif current is not None:
                current[0] += b" " + item
    flush()
    return result


def classify(exc: BaseException, label: str) -> EngineError:
    """Turn a low-level exception into an EngineError with the right retry decision."""
    if isinstance(exc, EngineError):
        return exc
    text = str(exc)
    lowered = text.lower()
    if isinstance(exc, ssl.SSLCertVerificationError):
        return EngineError(f"{label}: TLS certificate is not trusted ({exc.verify_message})", transient=False)
    if isinstance(exc, imaplib.IMAP4.error):
        if any(h in lowered for h in AUTH_HINTS):
            return EngineError(f"{label}: login failed - check the user name and password", transient=False)
        if any(h in lowered for h in QUOTA_HINTS):
            return EngineError(f"{label}: mailbox is over quota", transient=False)
        return EngineError(f"{label}: IMAP error: {text}", transient=True)
    if isinstance(exc, socket.gaierror):
        return EngineError(f"{label}: cannot resolve host ({text})", transient=True)
    if isinstance(exc, (TimeoutError, ConnectionError, ssl.SSLError, OSError)):
        return EngineError(f"{label}: connection problem ({exc.__class__.__name__}: {text})", transient=True)
    return EngineError(f"{label}: unexpected error ({exc.__class__.__name__}: {text})", transient=True)


# --------------------------------------------------------------------------- client


class ImapClient:
    """Connected, logged-in IMAP session."""

    def __init__(self, conn: imaplib.IMAP4, label: str) -> None:
        self.conn = conn
        self.label = label
        self.capabilities: frozenset[str] = frozenset(str(c).upper() for c in conn.capabilities)

    @classmethod
    def connect(cls, endpoint: Endpoint, *, verify_tls: bool, timeout: float, label: str) -> ImapClient:
        context = ssl.create_default_context()
        if not verify_tls:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        try:
            conn: imaplib.IMAP4
            if endpoint.security is Security.SSL:
                conn = imaplib.IMAP4_SSL(endpoint.host, endpoint.port, ssl_context=context, timeout=timeout)
            else:
                conn = imaplib.IMAP4(endpoint.host, endpoint.port, timeout=timeout)
                try:
                    conn.starttls(ssl_context=context)
                except BaseException:
                    with suppress(OSError):  # never let cleanup hide the real error
                        conn.shutdown()
                    raise
            try:
                conn.login(endpoint.user, endpoint.password)
                typ, data = conn.capability()
                if typ == "OK" and data and isinstance(data[-1], bytes):
                    conn.capabilities = tuple(data[-1].decode().upper().split())
            except BaseException:
                with suppress(OSError):
                    conn.shutdown()
                raise
        except Exception as exc:
            raise classify(exc, label) from exc
        return cls(conn, label)

    def _check(self, typ: str, data: Sequence[object], what: str) -> None:
        if typ != "OK":
            detail = b" ".join(d for d in data if isinstance(d, bytes)).decode("utf-8", "replace")
            raise classify(imaplib.IMAP4.error(f"{what} failed: {detail}"), self.label)

    @contextmanager
    def errors(self) -> Iterator[None]:
        try:
            yield
        except EngineError:
            raise
        except Exception as exc:
            raise classify(exc, self.label) from exc

    def list_folders(self) -> list[Folder]:
        with self.errors():
            typ, data = self.conn.list()
            self._check(typ, data, "LIST")
        folders = [f for f in (parse_list_line(item) for item in data) if f is not None]
        return [f for f in folders if f.selectable]

    def select(self, folder: str, *, readonly: bool) -> int:
        with self.errors():
            typ, data = self.conn.select(quote(folder), readonly=readonly)
            self._check(typ, data, f"SELECT {folder}")
        try:
            return int(data[0]) if data and data[0] else 0
        except (TypeError, ValueError):
            return 0

    def create(self, folder: str) -> None:
        with self.errors():
            typ, data = self.conn.create(quote(folder))
        if typ != "OK":
            text = b" ".join(d for d in data if isinstance(d, bytes)).decode("utf-8", "replace").lower()
            if "already" not in text and "exists" not in text:
                self._check(typ, data, f"CREATE {folder}")
        with self.errors():
            self.conn.subscribe(quote(folder))

    def search(self, *criteria: str) -> list[str]:
        with self.errors():
            typ, data = self.conn.uid("SEARCH", *criteria)
            self._check(typ, data, "SEARCH")
        if not data or not data[0]:
            return []
        first = data[0]
        return first.decode().split() if isinstance(first, bytes) else []

    def fetch_meta(self, uids: Sequence[str]) -> list[MessageMeta]:
        result: list[MessageMeta] = []
        for start in range(0, len(uids), FETCH_CHUNK):
            chunk = ",".join(uids[start : start + FETCH_CHUNK])
            with self.errors():
                typ, data = self.conn.uid(
                    "FETCH", chunk, "(UID RFC822.SIZE INTERNALDATE FLAGS BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)])"
                )
                self._check(typ, data, "FETCH")
            result.extend(parse_fetch_meta(data))
        return result

    def fetch_body(self, uid: str) -> bytes:
        with self.errors():
            typ, data = self.conn.uid("FETCH", uid, "(BODY.PEEK[])")
            self._check(typ, data, f"FETCH {uid}")
        for item in data:
            if isinstance(item, tuple) and isinstance(item[1], bytes):
                return item[1]
        raise EngineError(f"{self.label}: message {uid} has no body (deleted meanwhile?)", transient=True)

    def append(self, folder: str, flags: Sequence[str], internal_date: str | None, raw: bytes) -> None:
        flag_list = "(" + " ".join(flags) + ")" if flags else None
        with self.errors():
            typ, data = self.conn.append(quote(folder), flag_list, internal_date, raw)
            self._check(typ, data, f"APPEND {folder}")

    def delete(self, uid: str) -> bool:
        """Flag a message deleted; returns True when it was expunged immediately (UIDPLUS)."""
        with self.errors():
            typ, data = self.conn.uid("STORE", uid, "+FLAGS.SILENT", "(\\Deleted)")
            self._check(typ, data, f"STORE {uid}")
            if "UIDPLUS" in self.capabilities:
                typ, data = self.conn.uid("EXPUNGE", uid)
                self._check(typ, data, f"EXPUNGE {uid}")
                return True
        return False

    def expunge(self) -> None:
        with self.errors():
            typ, data = self.conn.expunge()
            self._check(typ, data, "EXPUNGE")

    def close(self) -> None:
        try:
            self.conn.logout()
        except (imaplib.IMAP4.error, OSError):
            with suppress(OSError):
                self.conn.shutdown()
