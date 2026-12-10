"""Parse and validate the uploaded CSV.

Migration CSV columns (header names are case-insensitive, `,` `;` or tab separated):

    src_user, src_password, dst_user, dst_password            required
    src_host, dst_host                                        required unless set as defaults in the form
    src_port, src_security, dst_port, dst_security            optional (security: ssl | starttls)

Clean-up CSV columns: user, password, host (or default), port, security.

The file is parsed in memory and never written to disk; passwords are encrypted before they are stored.
"""

from __future__ import annotations

import csv
import io
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from imap_migration_hub.errors import CsvImportError, DestinationNotAllowedError
from imap_migration_hub.models import Endpoint, JobKind, Security
from imap_migration_hub.security import Resolver, check_destination, system_resolver

# Length limits per field; bandit mistakes the "password" key for a secret.
MAX_FIELD = {"host": 253, "user": 320, "password": 1024}  # nosec B105
FORBIDDEN_CHARS = ("\r", "\n", "\x00")

# Column-name aliases; the *_password values are column names, not secrets.
ALIASES = {
    "source_host": "src_host",
    "source_user": "src_user",
    "source_password": "src_password",  # nosec B105
    "source_port": "src_port",
    "source_security": "src_security",
    "destination_host": "dst_host",
    "destination_user": "dst_user",
    "destination_password": "dst_password",  # nosec B105
    "destination_port": "dst_port",
    "destination_security": "dst_security",
    "host1": "src_host",
    "user1": "src_user",
    "password1": "src_password",
    "host2": "dst_host",
    "user2": "dst_user",
    "password2": "dst_password",
    "login": "user",
    "email": "user",
    "haslo": "password",
}


@dataclass(frozen=True)
class EndpointDefaults:
    host: str = ""
    port: int | None = None
    security: Security = Security.SSL


@dataclass(frozen=True)
class EgressPolicy:
    allowed_ports: tuple[int, ...]
    allow_private: bool
    allowlist: tuple[str, ...] = ()
    resolver: Resolver = system_resolver


@dataclass
class ParsedRow:
    line: int
    source: Endpoint | None = None
    target: Endpoint | None = None
    errors: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors


@dataclass
class ImportResult:
    kind: JobKind
    rows: list[ParsedRow]

    @property
    def valid(self) -> list[ParsedRow]:
        return [r for r in self.rows if r.ok]

    @property
    def invalid(self) -> list[ParsedRow]:
        return [r for r in self.rows if not r.ok]


def decode_upload(data: bytes) -> str:
    """UTF-8 (with or without BOM) first, then Windows-1250, which Polish Excel uses for "CSV"."""
    for encoding in ("utf-8-sig", "cp1250"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    raise CsvImportError("the file is neither UTF-8 nor Windows-1250 text")


def _dialect(sample: str) -> type[csv.Dialect] | csv.Dialect:
    first_line = sample.splitlines()[0] if sample else ""
    counts = {d: first_line.count(d) for d in (",", ";", "\t")}
    delimiter = max(counts, key=lambda d: counts[d])
    if counts[delimiter] == 0:
        raise CsvImportError("cannot detect the separator; use comma, semicolon or tab")

    class Detected(csv.excel):
        pass

    Detected.delimiter = delimiter
    return Detected


def _normalise_header(name: str) -> str:
    key = name.strip().lower().replace(" ", "_").replace("-", "_")
    return ALIASES.get(key, key)


def _clean(value: str | None) -> str:
    return (value or "").strip()


class _RowValidator:
    def __init__(self, policy: EgressPolicy) -> None:
        self.policy = policy
        self._host_cache: dict[tuple[str, int], str | None] = {}

    def endpoint(
        self, row: Mapping[str, str], prefix: str, defaults: EndpointDefaults, errors: list[str], label: str
    ) -> Endpoint | None:
        host = _clean(row.get(f"{prefix}host")) or defaults.host
        user = _clean(row.get(f"{prefix}user"))
        # passwords keep their spaces: only line breaks are invalid
        password = row.get(f"{prefix}password") or ""
        security_raw = _clean(row.get(f"{prefix}security")).lower()
        port_raw = _clean(row.get(f"{prefix}port"))
        start = len(errors)

        security = defaults.security
        if security_raw:
            try:
                security = Security(security_raw)
            except ValueError:
                errors.append(f"{label}: security must be ssl or starttls")
        port = defaults.port or security.default_port
        if port_raw:
            if port_raw.isdigit() and 0 < int(port_raw) < 65536:
                port = int(port_raw)
            else:
                errors.append(f"{label}: invalid port {port_raw!r}")

        for name, value in (("host", host), ("user", user), ("password", password)):
            if not value:
                errors.append(f"{label}: {name} is missing")
            elif len(value) > MAX_FIELD[name]:
                errors.append(f"{label}: {name} is too long")
            elif any(ch in value for ch in FORBIDDEN_CHARS):
                errors.append(f"{label}: {name} contains a line break")
        if len(errors) == start:
            problem = self._check_host(host, port)
            if problem:
                errors.append(f"{label}: {problem}")
        if len(errors) > start:
            return None
        return Endpoint(host=host.lower(), port=port, security=security, user=user, password=password)

    def _check_host(self, host: str, port: int) -> str | None:
        key = (host.lower(), port)
        if key not in self._host_cache:
            try:
                check_destination(
                    host,
                    port,
                    allowed_ports=self.policy.allowed_ports,
                    allow_private=self.policy.allow_private,
                    allowlist=self.policy.allowlist,
                    resolver=self.policy.resolver,
                )
                self._host_cache[key] = None
            except DestinationNotAllowedError as exc:
                self._host_cache[key] = str(exc)
        return self._host_cache[key]


def parse_csv(
    data: bytes,
    kind: JobKind,
    policy: EgressPolicy,
    *,
    max_rows: int,
    source_defaults: EndpointDefaults | None = None,
    target_defaults: EndpointDefaults | None = None,
) -> ImportResult:
    text = decode_upload(data)
    if not text.strip():
        raise CsvImportError("the file is empty")
    reader = csv.DictReader(io.StringIO(text, newline=""), dialect=_dialect(text[:4096]))
    if not reader.fieldnames:
        raise CsvImportError("the file has no header row")
    reader.fieldnames = [_normalise_header(h) for h in reader.fieldnames]
    headers = set(reader.fieldnames)

    required: Iterable[str]
    if kind is JobKind.MIGRATE:
        required = ("src_user", "src_password", "dst_user", "dst_password")
    else:
        required = ("user", "password")
    missing = [h for h in required if h not in headers]
    if missing:
        raise CsvImportError(f"missing column(s): {', '.join(missing)}")

    validator = _RowValidator(policy)
    src_defaults = source_defaults or EndpointDefaults()
    dst_defaults = target_defaults or EndpointDefaults()
    rows: list[ParsedRow] = []
    seen: dict[tuple[str, ...], int] = {}
    try:
        for record in reader:
            if all(not _clean(v) for k, v in record.items() if k is not None and isinstance(v, str)):
                continue  # blank line
            if len(rows) >= max_rows:
                raise CsvImportError(f"too many rows (limit {max_rows})")
            row = ParsedRow(line=reader.line_num)
            if None in record:
                row.errors.append("more values than columns in the header")
            if kind is JobKind.MIGRATE:
                row.source = validator.endpoint(record, "src_", src_defaults, row.errors, "source")
                row.target = validator.endpoint(record, "dst_", dst_defaults, row.errors, "destination")
                if (
                    row.source
                    and row.target
                    and (
                        (row.source.host, row.source.port, row.source.user.lower())
                        == (row.target.host, row.target.port, row.target.user.lower())
                    )
                ):
                    row.errors.append("source and destination are the same mailbox")
            else:
                row.source = validator.endpoint(record, "", src_defaults, row.errors, "mailbox")
            if row.ok and row.source:
                key: tuple[str, ...] = (row.source.host, row.source.user.lower())
                if row.target:
                    key += (row.target.host, row.target.user.lower())
                if key in seen:
                    row.errors.append(f"duplicate of line {seen[key]}")
                else:
                    seen[key] = row.line
            if not row.ok:
                row.source = row.target = None  # never keep passwords of rejected rows
            rows.append(row)
    except csv.Error as exc:
        raise CsvImportError(f"malformed CSV near line {reader.line_num}: {exc}") from exc
    if not rows:
        raise CsvImportError("the file has a header but no data rows")
    return ImportResult(kind=kind, rows=rows)
