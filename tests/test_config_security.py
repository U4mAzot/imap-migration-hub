from __future__ import annotations

from pathlib import Path

import pytest

from imap_migration_hub.config import load_settings
from imap_migration_hub.errors import ConfigError, DestinationNotAllowedError
from imap_migration_hub.security import (
    REDACTED,
    Redactor,
    Vault,
    check_destination,
    csv_safe,
    hash_password,
    new_token,
    token_digest,
    verify_password,
)

from .conftest import ADMIN_HASH, KEY

BASE_ENV = {"IMH_SECRET_KEY": KEY, "IMH_ADMIN_USER": "admin", "IMH_ADMIN_PASSWORD_HASH": ADMIN_HASH}


# --------------------------------------------------------------------------- config


def test_defaults_are_secure() -> None:
    s = load_settings(BASE_ENV)
    assert s.cookie_secure is True
    assert s.verify_tls is True
    assert s.allow_private_hosts is False
    assert s.allowed_ports == (143, 993)
    assert s.wipe_after_success is True
    assert s.engine == "auto"
    assert s.db_path == Path("/data/hub.sqlite3")


def test_overrides() -> None:
    s = load_settings(
        {
            **BASE_ENV,
            "IMH_DATA_DIR": "/tmp/x",
            "IMH_ALLOWED_PORTS": "993, 1993",
            "IMH_ALLOW_PRIVATE_HOSTS": "yes",
            "IMH_HOST_ALLOWLIST": "*.example.com, imap.gmail.com",
            "IMH_ENGINE": "python",
            "IMH_WORKER_CONCURRENCY": "4",
            "IMH_TLS_VERIFY": "false",
        }
    )
    assert s.allowed_ports == (993, 1993)
    assert s.allow_private_hosts is True
    assert s.host_allowlist == ("*.example.com", "imap.gmail.com")
    assert s.engine == "python"
    assert s.worker_concurrency == 4
    assert s.verify_tls is False
    assert s.logs_dir == Path("/tmp/x/logs")


@pytest.mark.parametrize(
    ("env", "message"),
    [
        ({"IMH_SECRET_KEY": ""}, "IMH_SECRET_KEY is required"),
        ({"IMH_ADMIN_USER": ""}, "IMH_ADMIN_USER"),
        ({"IMH_ADMIN_PASSWORD_HASH": "plaintext"}, "never a plain password"),
        ({"IMH_ENGINE": "rsync"}, "IMH_ENGINE"),
        ({"IMH_ALLOWED_PORTS": "abc"}, "invalid port"),
        ({"IMH_ALLOWED_PORTS": "70000"}, "invalid port"),
        ({"IMH_ALLOWED_PORTS": ","}, "at least one port"),
        ({"IMH_WORKER_CONCURRENCY": "0"}, "range"),
        ({"IMH_WORKER_CONCURRENCY": "many"}, "integer"),
        ({"IMH_COOKIE_SECURE": "maybe"}, "true/false"),
    ],
)
def test_invalid_config(env: dict[str, str], message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        load_settings({**BASE_ENV, **env})


# --------------------------------------------------------------------------- passwords and tokens


def test_password_hash_roundtrip() -> None:
    encoded = hash_password("hunter2hunter2", n=2**10)
    assert encoded.startswith("scrypt:1024:")
    assert verify_password("hunter2hunter2", encoded)
    assert not verify_password("hunter2hunter3", encoded)
    assert hash_password("hunter2hunter2", n=2**10) != encoded  # random salt


@pytest.mark.parametrize("encoded", ["", "scrypt:x", "bcrypt:1:2:3:4:5", "scrypt:1024:8:1:!!!:???"])
def test_malformed_hash_never_verifies(encoded: str) -> None:
    assert not verify_password("anything", encoded)


def test_empty_password_refused() -> None:
    with pytest.raises(ValueError, match="empty"):
        hash_password("")


def test_tokens() -> None:
    a, b = new_token(), new_token()
    assert a != b
    assert len(a) >= 40
    assert token_digest(a) != a
    assert len(token_digest(a)) == 64


# --------------------------------------------------------------------------- vault


def test_vault_roundtrip_and_rotation() -> None:
    old = Vault.generate_key()
    token = Vault(old).encrypt("pässwörd")
    assert "pässwörd" not in token
    rotated = Vault(f"{Vault.generate_key()},{old}")
    assert rotated.decrypt(token) == "pässwörd"
    with pytest.raises(ConfigError):  # new tokens are encrypted with the new (first) key
        Vault(old).decrypt(rotated.encrypt("x"))


def test_vault_wrong_key() -> None:
    token = Vault(Vault.generate_key()).encrypt("secret")
    with pytest.raises(ConfigError, match="cannot be decrypted"):
        Vault(Vault.generate_key()).decrypt(token)


@pytest.mark.parametrize("key", ["", " , ", "not-a-fernet-key"])
def test_vault_bad_key(key: str) -> None:
    with pytest.raises(ConfigError):
        Vault(key)


# --------------------------------------------------------------------------- egress policy


def resolver_for(*addresses: str):  # type: ignore[no-untyped-def]
    def resolve(host: str, port: int) -> list[str]:
        return list(addresses)

    return resolve


def allowed(host: str, port: int = 993, **kw: object) -> None:
    check_destination(
        host,
        port,
        allowed_ports=kw.pop("ports", (143, 993)),  # type: ignore[arg-type]
        allow_private=bool(kw.pop("allow_private", False)),
        allowlist=kw.pop("allowlist", ()),  # type: ignore[arg-type]
        resolver=kw.pop("resolver", resolver_for("93.184.216.34")),  # type: ignore[arg-type]
    )


def test_public_host_allowed() -> None:
    allowed("imap.example.com")
    allowed("IMAP.Example.com.")


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.0.0.5",
        "192.168.1.1",
        "172.16.0.1",
        "169.254.169.254",
        "::1",
        "fe80::1",
        "0.0.0.0",
        "::ffff:127.0.0.1",
        "224.0.0.1",
        "100.64.0.1",
    ],
)
def test_private_and_metadata_addresses_blocked(address: str) -> None:
    with pytest.raises(DestinationNotAllowedError, match="private or reserved"):
        allowed("evil.example.com", resolver=resolver_for("93.184.216.34", address))


def test_private_allowed_when_configured() -> None:
    allowed("mail.internal", allow_private=True, resolver=resolver_for("10.0.0.5"))


@pytest.mark.parametrize("port", [22, 25, 80, 6379])
def test_port_blocked(port: int) -> None:
    with pytest.raises(DestinationNotAllowedError, match="port"):
        allowed("imap.example.com", port=port)


@pytest.mark.parametrize("host", ["", "bad host", "-x.example.com", "a" * 300, "exa mple.com", "x/../y", "a\nb"])
def test_invalid_hostnames(host: str) -> None:
    with pytest.raises(DestinationNotAllowedError, match="invalid host"):
        allowed(host)


def test_allowlist() -> None:
    allowed("imap.corp.example.com", allowlist=("*.example.com",))
    with pytest.raises(DestinationNotAllowedError, match="ALLOWLIST"):
        allowed("imap.other.org", allowlist=("*.example.com",))


def test_resolution_failure() -> None:
    def broken(host: str, port: int) -> list[str]:
        raise OSError("NXDOMAIN")

    with pytest.raises(DestinationNotAllowedError, match="cannot resolve"):
        allowed("nope.example.com", resolver=broken)
    with pytest.raises(DestinationNotAllowedError, match="cannot resolve"):
        allowed("empty.example.com", resolver=resolver_for())


def test_ip_literal_checked_too() -> None:
    allowed("93.184.216.34")
    with pytest.raises(DestinationNotAllowedError):
        allowed("127.0.0.1", resolver=resolver_for("127.0.0.1"))


# --------------------------------------------------------------------------- redaction and CSV safety


def test_redactor_removes_known_secrets_and_patterns() -> None:
    redact = Redactor(["Tajne#Haslo1", "ab"])  # too-short secrets are ignored, not over-redacted
    text = redact("LOGIN anna Tajne#Haslo1 / password=hunter2 / Authorization: Bearer abc.def / --password1 x1 ab")
    assert "Tajne#Haslo1" not in text
    assert "hunter2" not in text
    assert "abc.def" not in text
    assert "x1" not in text
    assert text.count(REDACTED) >= 4
    assert text.endswith(" ab")


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("=1+1", "'=1+1"),
        ("+cmd", "'+cmd"),
        ("-2", "'-2"),
        ("@SUM(A1)", "'@SUM(A1)"),
        ("\tx", "'\tx"),
        ("ok", "ok"),
        (None, ""),
        (42, "42"),
    ],
)
def test_csv_safe(value: object, expected: str) -> None:
    assert csv_safe(value) == expected
