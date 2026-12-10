"""Settings come from environment variables only, so secrets never live in a file in the image."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from imap_migration_hub.errors import ConfigError

ENGINES = ("auto", "imapsync", "python")


def _int(env: Mapping[str, str], name: str, default: int, minimum: int = 0, maximum: int | None = None) -> int:
    raw = env.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer, got {raw!r}") from exc
    if value < minimum or (maximum is not None and value > maximum):
        upper = f"..{maximum}" if maximum is not None else "+"
        raise ConfigError(f"{name} must be in range {minimum}{upper}, got {value}")
    return value


def _bool(env: Mapping[str, str], name: str, default: bool) -> bool:
    raw = env.get(name, "").strip().lower()
    if not raw:
        return default
    if raw in {"1", "true", "yes", "on"}:
        return True
    if raw in {"0", "false", "no", "off"}:
        return False
    raise ConfigError(f"{name} must be true/false, got {raw!r}")


def _list(env: Mapping[str, str], name: str, default: str) -> tuple[str, ...]:
    raw = env.get(name, default)
    return tuple(item.strip().lower() for item in raw.split(",") if item.strip())


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    secret_key: str
    admin_user: str
    admin_password_hash: str
    archive_dir: Path = Path("/archive")
    cookie_secure: bool = True
    session_hours: int = 8
    login_max_failures: int = 5
    login_window_minutes: int = 15
    max_upload_kb: int = 512
    max_rows: int = 1000
    worker_concurrency: int = 2
    per_host_limit: int = 2
    max_attempts: int = 4
    retry_base_seconds: int = 60
    lease_seconds: int = 120
    job_timeout_minutes: int = 720
    credential_ttl_hours: int = 24
    wipe_after_success: bool = True
    allowed_ports: tuple[int, ...] = (143, 993)
    allow_private_hosts: bool = False
    host_allowlist: tuple[str, ...] = ()
    engine: str = "auto"
    imapsync_path: str = "imapsync"
    log_tail_lines: int = 200
    log_retention_days: int = 30
    verify_tls: bool = True
    io_timeout_seconds: int = 120

    @property
    def db_path(self) -> Path:
        return self.data_dir / "hub.sqlite3"

    @property
    def logs_dir(self) -> Path:
        return self.data_dir / "logs"

    @property
    def work_dir(self) -> Path:
        return self.data_dir / "work"


def load_settings(env: Mapping[str, str] | None = None) -> Settings:
    env = os.environ if env is None else env

    secret_key = env.get("IMH_SECRET_KEY", "").strip()
    if not secret_key:
        raise ConfigError("IMH_SECRET_KEY is required (generate one with: imap-migration-hub gen-key)")
    admin_user = env.get("IMH_ADMIN_USER", "").strip()
    admin_hash = env.get("IMH_ADMIN_PASSWORD_HASH", "").strip()
    if not admin_user or not admin_hash:
        raise ConfigError(
            "IMH_ADMIN_USER and IMH_ADMIN_PASSWORD_HASH are required "
            "(create the hash with: imap-migration-hub hash-password)"
        )
    if not admin_hash.startswith("scrypt:"):
        raise ConfigError(
            "IMH_ADMIN_PASSWORD_HASH must be a scrypt: hash (imap-migration-hub hash-password), never a plain password"
        )

    engine = env.get("IMH_ENGINE", "auto").strip().lower() or "auto"
    if engine not in ENGINES:
        raise ConfigError(f"IMH_ENGINE must be one of {', '.join(ENGINES)}")

    ports: list[int] = []
    for item in _list(env, "IMH_ALLOWED_PORTS", "143,993"):
        if not item.isdigit() or not 0 < int(item) < 65536:
            raise ConfigError(f"IMH_ALLOWED_PORTS contains an invalid port: {item!r}")
        ports.append(int(item))
    if not ports:
        raise ConfigError("IMH_ALLOWED_PORTS must list at least one port")

    return Settings(
        data_dir=Path(env.get("IMH_DATA_DIR", "/data")),
        archive_dir=Path(env.get("IMH_ARCHIVE_DIR", "/archive")),
        secret_key=secret_key,
        admin_user=admin_user,
        admin_password_hash=admin_hash,
        cookie_secure=_bool(env, "IMH_COOKIE_SECURE", True),
        session_hours=_int(env, "IMH_SESSION_HOURS", 8, 1, 168),
        login_max_failures=_int(env, "IMH_LOGIN_MAX_FAILURES", 5, 1, 100),
        login_window_minutes=_int(env, "IMH_LOGIN_WINDOW_MINUTES", 15, 1, 1440),
        max_upload_kb=_int(env, "IMH_MAX_UPLOAD_KB", 512, 1, 10240),
        max_rows=_int(env, "IMH_MAX_ROWS", 1000, 1, 100000),
        worker_concurrency=_int(env, "IMH_WORKER_CONCURRENCY", 2, 1, 64),
        per_host_limit=_int(env, "IMH_PER_HOST_LIMIT", 2, 1, 64),
        max_attempts=_int(env, "IMH_MAX_ATTEMPTS", 4, 1, 20),
        retry_base_seconds=_int(env, "IMH_RETRY_BASE_SECONDS", 60, 1, 3600),
        lease_seconds=_int(env, "IMH_LEASE_SECONDS", 120, 10, 3600),
        job_timeout_minutes=_int(env, "IMH_JOB_TIMEOUT_MINUTES", 720, 1, 10080),
        credential_ttl_hours=_int(env, "IMH_CREDENTIAL_TTL_HOURS", 24, 1, 720),
        wipe_after_success=_bool(env, "IMH_WIPE_AFTER_SUCCESS", True),
        allowed_ports=tuple(ports),
        allow_private_hosts=_bool(env, "IMH_ALLOW_PRIVATE_HOSTS", False),
        host_allowlist=_list(env, "IMH_HOST_ALLOWLIST", ""),
        engine=engine,
        imapsync_path=env.get("IMH_IMAPSYNC_PATH", "imapsync").strip() or "imapsync",
        log_tail_lines=_int(env, "IMH_LOG_TAIL_LINES", 200, 10, 5000),
        log_retention_days=_int(env, "IMH_LOG_RETENTION_DAYS", 30, 1, 3650),
        verify_tls=_bool(env, "IMH_TLS_VERIFY", True),
        io_timeout_seconds=_int(env, "IMH_IO_TIMEOUT_SECONDS", 120, 5, 3600),
    )
