"""SQLite store: batches, the job queue, sessions and an audit trail.

The web app and the worker are separate processes sharing one database file (WAL mode). Every
operation opens its own short connection, and queue transitions run inside `BEGIN IMMEDIATE`, so
two workers can never claim the same job.
"""

from __future__ import annotations

import json
import sqlite3
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from imap_migration_hub.models import TERMINAL, Endpoint, JobKind, Mode, Progress, Security, Status

Clock = Callable[[], float]

SCHEMA = """
CREATE TABLE IF NOT EXISTS batches (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    options TEXT NOT NULL DEFAULT '{}',
    created_by TEXT NOT NULL,
    created_at REAL NOT NULL,
    credentials_wiped_at REAL
);
CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY,
    batch_id INTEGER NOT NULL REFERENCES batches(id) ON DELETE CASCADE,
    line INTEGER NOT NULL,
    kind TEXT NOT NULL,
    mode TEXT,
    status TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_run_at REAL,
    lease_owner TEXT,
    lease_expires_at REAL,
    src_host TEXT NOT NULL, src_port INTEGER NOT NULL, src_security TEXT NOT NULL,
    src_user TEXT NOT NULL, src_secret TEXT,
    dst_host TEXT, dst_port INTEGER, dst_security TEXT, dst_user TEXT, dst_secret TEXT,
    progress TEXT NOT NULL DEFAULT '{}',
    log_tail TEXT NOT NULL DEFAULT '',
    error TEXT,
    exit_code INTEGER,
    engine TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    started_at REAL,
    finished_at REAL
);
CREATE INDEX IF NOT EXISTS jobs_queue ON jobs(status, next_run_at);
CREATE INDEX IF NOT EXISTS jobs_batch ON jobs(batch_id);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    csrf TEXT NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS login_failures (
    key TEXT NOT NULL,
    at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS login_failures_key ON login_failures(key, at);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY,
    at REAL NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    ip TEXT
);
"""

ACTIVE_LEASE = json.dumps([Status.RUNNING.value, Status.CANCELLING.value])
RUNNABLE = json.dumps([Status.QUEUED.value, Status.RETRY.value])
IDLE = json.dumps([Status.DRAFT.value, *(s.value for s in TERMINAL)])
# All SQL below is static: lists are passed as one JSON parameter and expanded with json_each(),
# so no query is ever built from strings.


@dataclass(frozen=True)
class Batch:
    id: int
    name: str
    kind: JobKind
    options: dict[str, Any]
    created_by: str
    created_at: float
    credentials_wiped_at: float | None
    counts: dict[str, int]

    @property
    def total(self) -> int:
        return sum(self.counts.values())

    @property
    def active(self) -> int:
        return sum(self.counts.get(s.value, 0) for s in Status if s.is_active)


@dataclass(frozen=True)
class Job:
    id: int
    batch_id: int
    line: int
    kind: JobKind
    mode: Mode | None
    status: Status
    attempts: int
    next_run_at: float | None
    lease_owner: str | None
    src_host: str
    src_port: int
    src_security: Security
    src_user: str
    src_secret: str | None
    dst_host: str | None
    dst_port: int | None
    dst_security: Security | None
    dst_user: str | None
    dst_secret: str | None
    progress: Progress
    log_tail: str
    error: str | None
    exit_code: int | None
    engine: str | None
    created_at: float
    updated_at: float
    started_at: float | None
    finished_at: float | None

    @property
    def has_credentials(self) -> bool:
        return self.src_secret is not None and (self.kind is JobKind.CLEAN or self.dst_secret is not None)


def _job(row: sqlite3.Row) -> Job:
    return Job(
        id=row["id"],
        batch_id=row["batch_id"],
        line=row["line"],
        kind=JobKind(row["kind"]),
        mode=Mode(row["mode"]) if row["mode"] else None,
        status=Status(row["status"]),
        attempts=row["attempts"],
        next_run_at=row["next_run_at"],
        lease_owner=row["lease_owner"],
        src_host=row["src_host"],
        src_port=row["src_port"],
        src_security=Security(row["src_security"]),
        src_user=row["src_user"],
        src_secret=row["src_secret"],
        dst_host=row["dst_host"],
        dst_port=row["dst_port"],
        dst_security=Security(row["dst_security"]) if row["dst_security"] else None,
        dst_user=row["dst_user"],
        dst_secret=row["dst_secret"],
        progress=Progress.from_dict(json.loads(row["progress"] or "{}")),
        log_tail=row["log_tail"],
        error=row["error"],
        exit_code=row["exit_code"],
        engine=row["engine"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        started_at=row["started_at"],
        finished_at=row["finished_at"],
    )


def _ids(job_ids: Sequence[int] | None) -> str | None:
    return None if job_ids is None else json.dumps([int(i) for i in job_ids])


class Store:
    def __init__(self, path: Path, clock: Clock = time.time) -> None:
        self.path = path
        self.clock = clock

    # ------------------------------------------------------------------ plumbing

    @contextmanager
    def connect(self, *, immediate: bool = False) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA busy_timeout = 10000")
            conn.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
            try:
                yield conn
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            conn.execute("COMMIT")
        finally:
            conn.close()

    def init(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.path, isolation_level=None)
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(SCHEMA)
        finally:
            conn.close()
        self.path.chmod(0o600)

    # ------------------------------------------------------------------ batches

    def create_batch(
        self,
        name: str,
        kind: JobKind,
        created_by: str,
        rows: Sequence[tuple[int, Endpoint, Endpoint | None]],
        encrypt: Callable[[str], str],
        options: dict[str, Any] | None = None,
    ) -> int:
        now = self.clock()
        with self.connect(immediate=True) as conn:
            cur = conn.execute(
                "INSERT INTO batches(name, kind, options, created_by, created_at) VALUES (?,?,?,?,?)",
                (name, kind.value, json.dumps(options or {}), created_by, now),
            )
            batch_id = int(cur.lastrowid or 0)
            for line, src, dst in rows:
                conn.execute(
                    """INSERT INTO jobs(batch_id, line, kind, status, src_host, src_port, src_security, src_user,
                       src_secret, dst_host, dst_port, dst_security, dst_user, dst_secret, created_at, updated_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        batch_id,
                        line,
                        kind.value,
                        Status.DRAFT.value,
                        src.host,
                        src.port,
                        src.security.value,
                        src.user,
                        encrypt(src.password),
                        dst.host if dst else None,
                        dst.port if dst else None,
                        dst.security.value if dst else None,
                        dst.user if dst else None,
                        encrypt(dst.password) if dst else None,
                        now,
                        now,
                    ),
                )
        return batch_id

    def _batch(self, conn: sqlite3.Connection, row: sqlite3.Row) -> Batch:
        counts = {
            r["status"]: r["n"]
            for r in conn.execute(
                "SELECT status, COUNT(*) AS n FROM jobs WHERE batch_id=? GROUP BY status", (row["id"],)
            )
        }
        return Batch(
            id=row["id"],
            name=row["name"],
            kind=JobKind(row["kind"]),
            options=json.loads(row["options"]),
            created_by=row["created_by"],
            created_at=row["created_at"],
            credentials_wiped_at=row["credentials_wiped_at"],
            counts=counts,
        )

    def list_batches(self, limit: int = 100) -> list[Batch]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM batches ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            return [self._batch(conn, r) for r in rows]

    def get_batch(self, batch_id: int) -> Batch | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM batches WHERE id=?", (batch_id,)).fetchone()
            return self._batch(conn, row) if row else None

    def delete_batch(self, batch_id: int) -> bool:
        """Delete a batch with its jobs, unless something is still running."""
        with self.connect(immediate=True) as conn:
            busy = conn.execute(
                "SELECT COUNT(*) FROM jobs WHERE batch_id=? AND status IN (SELECT value FROM json_each(?))",
                (batch_id, ACTIVE_LEASE),
            ).fetchone()[0]
            if busy:
                return False
            conn.execute("DELETE FROM batches WHERE id=?", (batch_id,))
            return True

    # ------------------------------------------------------------------ jobs

    def list_jobs(self, batch_id: int) -> list[Job]:
        with self.connect() as conn:
            return [_job(r) for r in conn.execute("SELECT * FROM jobs WHERE batch_id=? ORDER BY line", (batch_id,))]

    def get_job(self, job_id: int) -> Job | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
            return _job(row) if row else None

    def enqueue(self, batch_id: int, mode: Mode, job_ids: Sequence[int] | None = None) -> int:
        """Queue every idle job of the batch (or the given ones) that still has credentials."""
        now = self.clock()
        with self.connect(immediate=True) as conn:
            return conn.execute(
                "UPDATE jobs SET status=?, mode=?, attempts=0, next_run_at=?, error=NULL, exit_code=NULL, "
                "progress='{}', log_tail='', finished_at=NULL, started_at=NULL, updated_at=? "
                "WHERE batch_id=? AND status IN (SELECT value FROM json_each(?)) AND src_secret IS NOT NULL "
                "AND (kind=? OR dst_secret IS NOT NULL) "
                "AND (? IS NULL OR id IN (SELECT value FROM json_each(?)))",
                (
                    Status.QUEUED.value,
                    mode.value,
                    now,
                    now,
                    batch_id,
                    IDLE,
                    JobKind.CLEAN.value,
                    _ids(job_ids),
                    _ids(job_ids) or "[]",
                ),
            ).rowcount

    def claim(self, owner: str, lease_seconds: int, per_host_limit: int) -> Job | None:
        """Atomically take the next runnable job, respecting the per-source-host concurrency limit."""
        now = self.clock()
        with self.connect(immediate=True) as conn:
            row = conn.execute(
                "SELECT j.id FROM jobs j WHERE j.status IN (SELECT value FROM json_each(?)) AND j.next_run_at <= ? "
                "AND (SELECT COUNT(*) FROM jobs r "
                "WHERE r.status IN (SELECT value FROM json_each(?)) AND r.src_host = j.src_host) < ? "
                "ORDER BY j.next_run_at, j.id LIMIT 1",
                (RUNNABLE, now, ACTIVE_LEASE, per_host_limit),
            ).fetchone()
            if row is None:
                return None
            conn.execute(
                """UPDATE jobs SET status=?, lease_owner=?, lease_expires_at=?, attempts=attempts+1,
                   started_at=COALESCE(started_at, ?), updated_at=? WHERE id=?""",
                (Status.RUNNING.value, owner, now + lease_seconds, now, now, row["id"]),
            )
            return _job(conn.execute("SELECT * FROM jobs WHERE id=?", (row["id"],)).fetchone())

    def heartbeat(
        self,
        job_id: int,
        owner: str,
        lease_seconds: int,
        progress: Progress | None = None,
        log_tail: str | None = None,
        engine: str | None = None,
    ) -> Status | None:
        """Extend the lease and save progress. Returns the current status, or None if the lease was lost."""
        now = self.clock()
        with self.connect(immediate=True) as conn:
            cur = conn.execute(
                "UPDATE jobs SET lease_expires_at=?, updated_at=?, progress=COALESCE(?, progress), "
                "log_tail=COALESCE(?, log_tail), engine=COALESCE(?, engine) WHERE id=? AND lease_owner=? "
                "AND status IN (SELECT value FROM json_each(?))",
                (
                    now + lease_seconds,
                    now,
                    json.dumps(progress.to_dict()) if progress is not None else None,
                    log_tail,
                    engine,
                    job_id,
                    owner,
                    ACTIVE_LEASE,
                ),
            )
            if cur.rowcount == 0:
                return None
            return Status(conn.execute("SELECT status FROM jobs WHERE id=?", (job_id,)).fetchone()[0])

    def finish(
        self,
        job_id: int,
        owner: str,
        status: Status,
        *,
        error: str | None = None,
        exit_code: int | None = None,
        engine: str | None = None,
        progress: Progress | None = None,
        log_tail: str | None = None,
        retry_at: float | None = None,
        wipe_credentials: bool = False,
    ) -> bool:
        now = self.clock()
        retrying = status is Status.RETRY
        with self.connect(immediate=True) as conn:
            cur = conn.execute(
                "UPDATE jobs SET status=?, error=?, exit_code=?, engine=COALESCE(?, engine), lease_owner=NULL, "
                "lease_expires_at=NULL, updated_at=?, next_run_at=COALESCE(?, next_run_at), "
                "finished_at=?, progress=COALESCE(?, progress), log_tail=COALESCE(?, log_tail), "
                "src_secret=CASE WHEN ? THEN NULL ELSE src_secret END, "
                "dst_secret=CASE WHEN ? THEN NULL ELSE dst_secret END "
                "WHERE id=? AND lease_owner=?",
                (
                    status.value,
                    error,
                    exit_code,
                    engine,
                    now,
                    (retry_at if retry_at is not None else now) if retrying else None,
                    None if retrying else now,
                    json.dumps(progress.to_dict()) if progress is not None else None,
                    log_tail,
                    wipe_credentials,
                    wipe_credentials,
                    job_id,
                    owner,
                ),
            )
            return cur.rowcount == 1

    def request_cancel(self, batch_id: int, job_ids: Sequence[int] | None = None) -> int:
        """Waiting jobs are cancelled at once; running ones are flagged and stopped by their worker."""
        now = self.clock()
        ids = _ids(job_ids)
        with self.connect(immediate=True) as conn:
            waiting = conn.execute(
                "UPDATE jobs SET status=?, finished_at=?, updated_at=?, error='cancelled by operator' "
                "WHERE batch_id=? AND status IN (SELECT value FROM json_each(?))"
                " AND (? IS NULL OR id IN (SELECT value FROM json_each(?)))",
                (Status.CANCELLED.value, now, now, batch_id, RUNNABLE, ids, ids or "[]"),
            ).rowcount
            running = conn.execute(
                "UPDATE jobs SET status=?, updated_at=? WHERE batch_id=? AND status=? "
                "AND (? IS NULL OR id IN (SELECT value FROM json_each(?)))",
                (Status.CANCELLING.value, now, batch_id, Status.RUNNING.value, ids, ids or "[]"),
            ).rowcount
            return waiting + running

    def reap_expired_leases(self, max_attempts: int) -> int:
        """Failover: a job whose worker died (lease expired) goes back to the queue or is closed."""
        now = self.clock()
        reaped = 0
        with self.connect(immediate=True) as conn:
            rows = conn.execute(
                "SELECT id, status, attempts FROM jobs "
                "WHERE status IN (SELECT value FROM json_each(?)) AND lease_expires_at < ?",
                (ACTIVE_LEASE, now),
            ).fetchall()
            for row in rows:
                if row["status"] == Status.CANCELLING.value:
                    status, error = Status.CANCELLED, "cancelled (worker stopped)"
                elif row["attempts"] >= max_attempts:
                    status, error = Status.FAILED, "worker stopped responding; no attempts left"
                else:
                    status, error = Status.RETRY, "worker stopped responding; job re-queued"
                conn.execute(
                    "UPDATE jobs SET status=?, error=?, lease_owner=NULL, lease_expires_at=NULL, next_run_at=?, "
                    "finished_at=?, updated_at=? WHERE id=?",
                    (
                        status.value,
                        error,
                        now,
                        None if status is Status.RETRY else now,
                        now,
                        row["id"],
                    ),
                )
                reaped += 1
        return reaped

    # ------------------------------------------------------------------ credentials lifecycle

    def wipe_batch_credentials(self, batch_id: int) -> int:
        """Erase stored passwords now. Jobs that were waiting are cancelled: they could never run."""
        now = self.clock()
        with self.connect(immediate=True) as conn:
            conn.execute(
                "UPDATE jobs SET status=?, error='credentials wiped', finished_at=?, updated_at=? "
                "WHERE batch_id=? AND status IN (SELECT value FROM json_each(?))",
                (Status.CANCELLED.value, now, now, batch_id, RUNNABLE),
            )
            n = conn.execute(
                "UPDATE jobs SET src_secret=NULL, dst_secret=NULL, updated_at=? WHERE batch_id=? "
                "AND status NOT IN (SELECT value FROM json_each(?)) "
                "AND (src_secret IS NOT NULL OR dst_secret IS NOT NULL)",
                (now, batch_id, ACTIVE_LEASE),
            ).rowcount
            remaining = conn.execute(
                "SELECT COUNT(*) FROM jobs WHERE batch_id=? AND (src_secret IS NOT NULL OR dst_secret IS NOT NULL)",
                (batch_id,),
            ).fetchone()[0]
            if not remaining:
                conn.execute("UPDATE batches SET credentials_wiped_at=? WHERE id=?", (now, batch_id))
            return int(n)

    def purge_expired_credentials(self, ttl_hours: int) -> int:
        """Credentials never outlive the TTL, whatever state the batch is in."""
        cutoff = self.clock() - ttl_hours * 3600
        with self.connect() as conn:
            ids = [
                r[0]
                for r in conn.execute(
                    "SELECT DISTINCT batch_id FROM jobs WHERE created_at < ? "
                    "AND (src_secret IS NOT NULL OR dst_secret IS NOT NULL)",
                    (cutoff,),
                )
            ]
        return sum(self.wipe_batch_credentials(batch_id) for batch_id in ids)

    def mark_wiped_if_empty(self, batch_id: int) -> None:
        with self.connect(immediate=True) as conn:
            remaining = conn.execute(
                "SELECT COUNT(*) FROM jobs WHERE batch_id=? AND (src_secret IS NOT NULL OR dst_secret IS NOT NULL)",
                (batch_id,),
            ).fetchone()[0]
            if not remaining:
                conn.execute(
                    "UPDATE batches SET credentials_wiped_at=COALESCE(credentials_wiped_at, ?) WHERE id=?",
                    (self.clock(), batch_id),
                )

    # ------------------------------------------------------------------ sessions and login throttling

    def create_session(self, token_hash: str, username: str, csrf: str, hours: int) -> None:
        now = self.clock()
        with self.connect(immediate=True) as conn:
            conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
            conn.execute(
                "INSERT INTO sessions(token_hash, username, csrf, created_at, expires_at) VALUES (?,?,?,?,?)",
                (token_hash, username, csrf, now, now + hours * 3600),
            )

    def get_session(self, token_hash: str) -> tuple[str, str] | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT username, csrf FROM sessions WHERE token_hash=? AND expires_at >= ?",
                (token_hash, self.clock()),
            ).fetchone()
            return (row["username"], row["csrf"]) if row else None

    def delete_session(self, token_hash: str) -> None:
        with self.connect(immediate=True) as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))

    def record_login_failure(self, key: str) -> None:
        with self.connect(immediate=True) as conn:
            conn.execute("INSERT INTO login_failures(key, at) VALUES (?, ?)", (key, self.clock()))

    def login_failures(self, key: str, window_minutes: int) -> int:
        cutoff = self.clock() - window_minutes * 60
        with self.connect(immediate=True) as conn:
            conn.execute("DELETE FROM login_failures WHERE at < ?", (cutoff,))
            return int(conn.execute("SELECT COUNT(*) FROM login_failures WHERE key=?", (key,)).fetchone()[0])

    def clear_login_failures(self, key: str) -> None:
        with self.connect(immediate=True) as conn:
            conn.execute("DELETE FROM login_failures WHERE key=?", (key,))

    # ------------------------------------------------------------------ audit

    def audit(self, actor: str, action: str, detail: str = "", ip: str | None = None) -> None:
        with self.connect(immediate=True) as conn:
            conn.execute(
                "INSERT INTO audit(at, actor, action, detail, ip) VALUES (?,?,?,?,?)",
                (self.clock(), actor, action, detail, ip),
            )

    def recent_audit(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.connect() as conn:
            return [dict(r) for r in conn.execute("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,))]
