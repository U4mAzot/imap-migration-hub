"""Password hashing, credential encryption, egress policy and log redaction."""

from __future__ import annotations

import base64
import fnmatch
import hashlib
import hmac
import ipaddress
import re
import secrets
import socket
from collections.abc import Callable, Iterable

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

from imap_migration_hub.errors import ConfigError, DestinationNotAllowedError

# scrypt parameters: N=2**15 needs 32 MiB RAM per hash; fast enough for a login form, slow for brute force.
SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_MAXMEM = 64 * 1024 * 1024
HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$")
CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
REDACTED = "***"


# --------------------------------------------------------------------------- passwords


def hash_password(password: str, *, n: int = SCRYPT_N) -> str:
    if not password:
        raise ValueError("password must not be empty")
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=n, r=SCRYPT_R, p=SCRYPT_P, maxmem=SCRYPT_MAXMEM)
    # ":" separated (not the usual "$"), because Docker Compose would expand "$" inside .env files
    return ":".join(
        [
            "scrypt",
            str(n),
            str(SCRYPT_R),
            str(SCRYPT_P),
            base64.b64encode(salt).decode(),
            base64.b64encode(digest).decode(),
        ]
    )


def verify_password(password: str, encoded: str) -> bool:
    try:
        scheme, n, r, p, salt_b64, digest_b64 = encoded.split(":")
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64, validate=True)
        expected = base64.b64decode(digest_b64, validate=True)
        actual = hashlib.scrypt(
            password.encode(), salt=salt, n=int(n), r=int(r), p=int(p), maxmem=SCRYPT_MAXMEM, dklen=len(expected)
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


def new_token() -> str:
    return secrets.token_urlsafe(32)


def token_digest(token: str) -> str:
    """Session ids are stored hashed, so a leaked database does not hand out live sessions."""
    return hashlib.sha256(token.encode()).hexdigest()


# --------------------------------------------------------------------------- credential vault


class Vault:
    """Encrypts mailbox passwords at rest. Several comma-separated keys allow key rotation (first one encrypts)."""

    def __init__(self, keys: str) -> None:
        parts = [k.strip() for k in keys.split(",") if k.strip()]
        if not parts:
            raise ConfigError("IMH_SECRET_KEY is empty")
        try:
            self._fernet = MultiFernet([Fernet(k.encode()) for k in parts])
        except (ValueError, TypeError) as exc:
            raise ConfigError("IMH_SECRET_KEY must be a Fernet key (imap-migration-hub gen-key)") from exc

    @staticmethod
    def generate_key() -> str:
        return Fernet.generate_key().decode()

    def encrypt(self, plaintext: str) -> str:
        return self._fernet.encrypt(plaintext.encode()).decode()

    def decrypt(self, token: str) -> str:
        try:
            return self._fernet.decrypt(token.encode()).decode()
        except InvalidToken as exc:
            raise ConfigError("stored credentials cannot be decrypted with the current IMH_SECRET_KEY") from exc


# --------------------------------------------------------------------------- egress policy (SSRF)

Resolver = Callable[[str, int], Iterable[str]]


def system_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [str(info[4][0]) for info in infos]


def _is_public(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    # is_global is False for private, loopback, link-local, CGNAT (100.64/10), documentation and reserved ranges
    return ip.is_global and not ip.is_multicast


def check_destination(
    host: str,
    port: int,
    *,
    allowed_ports: Iterable[int],
    allow_private: bool,
    allowlist: Iterable[str] = (),
    resolver: Resolver = system_resolver,
) -> None:
    """Raise DestinationNotAllowedError unless host:port is a legitimate IMAP target.

    The app connects wherever the CSV says, so without this check it could be used to probe the
    internal network or a cloud metadata endpoint (169.254.169.254).
    """
    host = host.strip().rstrip(".").lower()
    if port not in set(allowed_ports):
        raise DestinationNotAllowedError(f"port {port} is not allowed")
    is_ip_literal = True
    try:
        ipaddress.ip_address(host)
    except ValueError:
        is_ip_literal = False
    if not is_ip_literal and not HOSTNAME_RE.match(host):
        raise DestinationNotAllowedError(f"invalid host name: {host!r}")
    patterns = [p for p in allowlist if p]
    if patterns and not any(fnmatch.fnmatchcase(host, p) for p in patterns):
        raise DestinationNotAllowedError(f"host {host} is not on IMH_HOST_ALLOWLIST")
    if allow_private:
        return
    try:
        addresses = list(resolver(host, port))
    except (OSError, UnicodeError) as exc:
        raise DestinationNotAllowedError(f"cannot resolve {host}: {exc}") from exc
    if not addresses:
        raise DestinationNotAllowedError(f"cannot resolve {host}")
    for address in addresses:
        if not _is_public(address):
            raise DestinationNotAllowedError(
                f"{host} resolves to a private or reserved address ({address}); set IMH_ALLOW_PRIVATE_HOSTS=true "
                "if this is intended"
            )


# --------------------------------------------------------------------------- redaction and output safety

_PATTERNS = [
    (re.compile(r"(?i)(\b(?:login|authenticate)\s+\S+\s+)(\"[^\"]*\"|\S+)"), r"\1" + REDACTED),
    (re.compile(r"(?i)(--password[12]?[ =])(\S+)"), r"\1" + REDACTED),
    (re.compile(r"(?i)(password\s*[:=]\s*)(\S+)"), r"\1" + REDACTED),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+"), r"\1" + REDACTED),
]


class Redactor:
    """Removes known secrets and password-looking fragments from text before it is stored or shown."""

    def __init__(self, secrets_: Iterable[str] = ()) -> None:
        self._secrets = sorted({s for s in secrets_ if s and len(s) >= 3}, key=len, reverse=True)

    def __call__(self, text: str) -> str:
        for secret in self._secrets:
            text = text.replace(secret, REDACTED)
        for pattern, repl in _PATTERNS:
            text = pattern.sub(repl, text)
        return text


def csv_safe(value: object) -> str:
    """Neutralise spreadsheet formulas in exported CSV cells (CSV injection)."""
    text = "" if value is None else str(value)
    if text.startswith(CSV_FORMULA_PREFIXES):
        return "'" + text
    return text
