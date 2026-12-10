"""The worker process: takes jobs from the queue and runs them with the right engine.

Failover built in:
  * leases + heartbeats: if a worker dies, its jobs return to the queue (`reap_expired_leases`),
  * transient errors are retried with exponential backoff and jitter, permanent ones are parked
    as "needs attention" instead of hammering a server with a wrong password,
  * per-host concurrency limit, so one slow provider cannot block everything,
  * credentials are erased after a successful migration and never outlive the TTL,
  * the destination is re-checked against the egress policy right before connecting.
"""

from __future__ import annotations

import collections
import logging
import os
import secrets
import shutil
import socket
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from imap_migration_hub.config import Settings
from imap_migration_hub.db import Job, Store
from imap_migration_hub.engines.base import CleanEngine, MigrationEngine, RunContext
from imap_migration_hub.engines.cleaner import CleanerEngine
from imap_migration_hub.engines.imapsync import ImapsyncEngine
from imap_migration_hub.engines.pymigrate import PythonMigrationEngine
from imap_migration_hub.errors import CancelledError, DestinationNotAllowedError, EngineError
from imap_migration_hub.models import CleanOptions, Endpoint, JobKind, Mode, Progress, Status
from imap_migration_hub.security import Redactor, Resolver, Vault, check_destination, system_resolver

log = logging.getLogger(__name__)

HEARTBEAT_SECONDS = 5.0
IDLE_SLEEP_SECONDS = 2.0
HOUSEKEEPING_SECONDS = 30.0
MAX_BACKOFF_SECONDS = 3600


def backoff_seconds(attempt: int, base: int) -> float:
    """Exponential backoff with +-20 % jitter: 1x, 2x, 4x ... base, capped at one hour."""
    delay = float(min(MAX_BACKOFF_SECONDS, base * 2 ** max(0, attempt - 1)))
    jitter = (secrets.randbelow(401) - 200) / 1000  # -0.2 .. +0.2
    return max(1.0, delay * (1 + jitter))


@dataclass
class RunState:
    progress: Progress = field(default_factory=Progress)
    stop: bool = False  # cancel requested or lease lost
    lost: bool = False  # lease lost: another worker owns the job now
    engine: str | None = None


@dataclass
class Engines:
    imapsync: ImapsyncEngine
    python: MigrationEngine
    cleaner: CleanEngine

    @classmethod
    def default(cls, settings: Settings) -> Engines:
        return cls(
            imapsync=ImapsyncEngine(settings.imapsync_path), python=PythonMigrationEngine(), cleaner=CleanerEngine()
        )

    def for_migration(self, preference: str) -> MigrationEngine:
        if preference == "python":
            return self.python
        if preference == "imapsync" or self.imapsync.available():
            return self.imapsync
        return self.python  # "auto" without imapsync installed


class JobRunner:
    """Runs one claimed job end to end and records the outcome."""

    def __init__(
        self,
        settings: Settings,
        store: Store,
        vault: Vault,
        engines: Engines,
        owner: str,
        *,
        resolver: Resolver = system_resolver,
        clock: Callable[[], float] = time.time,
        heartbeat_seconds: float = HEARTBEAT_SECONDS,
    ) -> None:
        self.settings = settings
        self.store = store
        self.vault = vault
        self.engines = engines
        self.owner = owner
        self.resolver = resolver
        self.clock = clock
        self.heartbeat_seconds = heartbeat_seconds

    def _endpoint(self, job: Job, side: str) -> Endpoint:
        secret = job.src_secret if side == "src" else job.dst_secret
        if secret is None:
            raise EngineError("credentials were wiped; import the CSV again", transient=False)
        if side == "src":
            host, port, security, user = job.src_host, job.src_port, job.src_security, job.src_user
        else:
            if not (job.dst_host and job.dst_port and job.dst_security and job.dst_user):
                raise EngineError("job has no destination mailbox", transient=False)
            host, port, security, user = job.dst_host, job.dst_port, job.dst_security, job.dst_user
        try:
            check_destination(
                host,
                port,
                allowed_ports=self.settings.allowed_ports,
                allow_private=self.settings.allow_private_hosts,
                allowlist=self.settings.host_allowlist,
                resolver=self.resolver,
            )
        except DestinationNotAllowedError as exc:
            raise EngineError(f"blocked by egress policy: {exc}", transient=False) from exc
        return Endpoint(host=host, port=port, security=security, user=user, password=self.vault.decrypt(secret))

    def run(self, job: Job) -> Status:
        if job.mode is None:  # pragma: no cover - enqueue always sets a mode
            raise ValueError(f"job {job.id} has no mode")
        mode = job.mode
        self.settings.logs_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.settings.work_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        work_dir = self.settings.work_dir / f"job-{job.id}-{uuid.uuid4().hex[:8]}"
        work_dir.mkdir(mode=0o700)
        log_path = self.settings.logs_dir / f"job-{job.id}.log"
        tail: collections.deque[str] = collections.deque(maxlen=self.settings.log_tail_lines)
        redact = Redactor()
        lock = threading.Lock()
        state = RunState()

        fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        log_file = os.fdopen(fd, "a", encoding="utf-8")

        def write_log(line: str) -> None:
            clean = redact(line)
            stamp = time.strftime("%Y-%m-%d %H:%M:%S")
            with lock:
                tail.append(clean)
                log_file.write(f"{stamp} {clean}\n")
                log_file.flush()

        def report(progress: Progress) -> None:
            with lock:
                state.progress = progress

        def snapshot() -> tuple[Progress, str]:
            with lock:
                return Progress.from_dict(state.progress.to_dict()), "\n".join(tail)

        stop_heartbeat = threading.Event()

        def heartbeat() -> None:
            while not stop_heartbeat.wait(self.heartbeat_seconds):
                progress, text = snapshot()
                status = self.store.heartbeat(
                    job.id, self.owner, self.settings.lease_seconds, progress, text, engine=state.engine
                )
                if status is None:
                    state.lost = state.stop = True
                elif status is Status.CANCELLING:
                    state.stop = True

        beat = threading.Thread(target=heartbeat, name=f"heartbeat-{job.id}", daemon=True)
        engine_name: str | None = None

        def finish(status: Status, *, result: Progress | None = None, **kw: Any) -> Status:
            return self._finish(job, status, result, snapshot, engine_name, write_log, state, **kw)

        try:
            write_log(f"=== attempt {job.attempts} of job {job.id} ({job.kind.value}, mode {mode.value}) ===")
            beat.start()
            ctx = RunContext(
                job_id=job.id,
                mode=mode,
                work_dir=work_dir,
                log=write_log,
                report=report,
                should_stop=lambda: state.stop,
                timeout_seconds=self.settings.job_timeout_minutes * 60,
                verify_tls=self.settings.verify_tls,
                io_timeout=self.settings.io_timeout_seconds,
            )
            source = self._endpoint(job, "src")
            secrets_ = [source.password]
            if job.kind is JobKind.MIGRATE:
                target = self._endpoint(job, "dst")
                secrets_.append(target.password)
                redact = Redactor(secrets_)
                engine = self.engines.for_migration(self.settings.engine)
                engine_name = state.engine = engine.name
                write_log(f"Engine: {engine.name}")
                result = engine.migrate(source, target, ctx)
            else:
                redact = Redactor(secrets_)
                batch = self.store.get_batch(job.batch_id)
                options = CleanOptions.from_dict(batch.options if batch else {})
                engine_name = state.engine = self.engines.cleaner.name
                result = self.engines.cleaner.clean(source, options, self.settings.archive_dir, ctx)
            return finish(Status.DONE, result=result)
        except CancelledError:
            write_log("Cancelled")
            return finish(Status.CANCELLED, error="cancelled by operator")
        except EngineError as exc:
            message = redact(str(exc))  # errors are shown in the UI: never with a password in them
            write_log(f"ERROR: {message}")
            if not exc.transient:
                return finish(Status.NEEDS_ATTENTION, error=message, code=exc.code)
            if job.attempts >= self.settings.max_attempts:
                return finish(Status.FAILED, error=f"{message} (gave up after {job.attempts} attempts)", code=exc.code)
            delay = backoff_seconds(job.attempts, self.settings.retry_base_seconds)
            write_log(f"Will retry in {int(delay)} s (attempt {job.attempts + 1} of {self.settings.max_attempts})")
            return finish(Status.RETRY, error=message, code=exc.code, retry_at=self.clock() + delay)
        except Exception as exc:  # a bug must not kill the worker; treat it like a transient failure
            log.exception("job %s crashed", job.id)
            write_log(f"ERROR: internal error ({exc.__class__.__name__}: {redact(str(exc))})")
            status = Status.FAILED if job.attempts >= self.settings.max_attempts else Status.RETRY
            delay = backoff_seconds(job.attempts, self.settings.retry_base_seconds)
            return finish(status, error=f"internal error: {exc.__class__.__name__}", retry_at=self.clock() + delay)
        finally:
            stop_heartbeat.set()
            if beat.is_alive():
                beat.join(timeout=self.heartbeat_seconds + 5)
            log_file.close()
            shutil.rmtree(work_dir, ignore_errors=True)

    def _finish(
        self,
        job: Job,
        status: Status,
        result: Progress | None,
        snapshot: Callable[[], tuple[Progress, str]],
        engine_name: str | None,
        write_log: Callable[[str], None],
        state: RunState,
        *,
        error: str | None = None,
        code: int | None = None,
        retry_at: float | None = None,
    ) -> Status:
        if state.lost:
            write_log("Lease lost (job was re-queued or cancelled elsewhere); result discarded")
            return Status.CANCELLED
        if status is Status.DONE:
            write_log("Finished successfully")
        progress, text = snapshot()
        if result is not None:
            progress = result
        wipe = status is Status.DONE and job.mode is Mode.RUN and self.settings.wipe_after_success
        if wipe:
            write_log("Credentials erased")
            _, text = snapshot()
        self.store.finish(
            job.id,
            self.owner,
            status,
            error=error,
            exit_code=code,
            engine=engine_name,
            progress=progress,
            log_tail=text,
            retry_at=retry_at,
            wipe_credentials=wipe,
        )
        if wipe:
            self.store.mark_wiped_if_empty(job.batch_id)
        return status


class Worker:
    """Thread pool around JobRunner plus periodic housekeeping."""

    def __init__(self, settings: Settings, store: Store, vault: Vault, engines: Engines | None = None) -> None:
        self.settings = settings
        self.store = store
        self.vault = vault
        self.engines = engines or Engines.default(settings)
        self.owner = f"{socket.gethostname()}-{os.getpid()}-{uuid.uuid4().hex[:6]}"
        self.stop = threading.Event()

    def housekeeping(self) -> None:
        reaped = self.store.reap_expired_leases(self.settings.max_attempts)
        wiped = self.store.purge_expired_credentials(self.settings.credential_ttl_hours)
        if reaped or wiped:
            log.info("housekeeping: %d stale jobs recovered, %d credential sets expired", reaped, wiped)
        cutoff = time.time() - self.settings.log_retention_days * 86400
        if self.settings.logs_dir.is_dir():
            for path in self.settings.logs_dir.glob("job-*.log"):
                if path.stat().st_mtime < cutoff:
                    path.unlink(missing_ok=True)
        if self.settings.work_dir.is_dir():  # leftovers of a crashed run (may contain password files)
            stale = time.time() - (self.settings.job_timeout_minutes * 60 + 3600)
            for path in self.settings.work_dir.iterdir():
                if path.stat().st_mtime < stale:
                    shutil.rmtree(path, ignore_errors=True)

    def _loop(self, index: int) -> None:
        runner = JobRunner(self.settings, self.store, self.vault, self.engines, f"{self.owner}-{index}")
        while not self.stop.is_set():
            try:
                job = self.store.claim(runner.owner, self.settings.lease_seconds, self.settings.per_host_limit)
            except Exception:
                log.exception("cannot claim a job; retrying")
                job = None
            if job is None:
                self.stop.wait(IDLE_SLEEP_SECONDS)
                continue
            log.info("job %s: start (%s, %s, attempt %s)", job.id, job.kind.value, job.mode, job.attempts)
            status = runner.run(job)
            log.info("job %s: %s", job.id, status.value)

    def run_forever(self) -> None:
        self.store.init()
        log.info("worker %s started with %d slots", self.owner, self.settings.worker_concurrency)
        threads = [
            threading.Thread(target=self._loop, args=(i,), name=f"slot-{i}", daemon=True)
            for i in range(self.settings.worker_concurrency)
        ]
        for thread in threads:
            thread.start()
        while not self.stop.is_set():
            try:
                self.housekeeping()
            except Exception:
                log.exception("housekeeping failed")
            self.stop.wait(HOUSEKEEPING_SECONDS)
        for thread in threads:
            thread.join(timeout=60)
        log.info("worker stopped")
