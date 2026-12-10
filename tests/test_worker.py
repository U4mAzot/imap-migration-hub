from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

import pytest

from imap_migration_hub.config import Settings
from imap_migration_hub.db import Job, Store
from imap_migration_hub.engines.base import RunContext
from imap_migration_hub.engines.cleaner import CleanerEngine
from imap_migration_hub.engines.imapsync import ImapsyncEngine
from imap_migration_hub.errors import EngineError
from imap_migration_hub.models import CleanOptions, Endpoint, JobKind, Mode, Progress, Status
from imap_migration_hub.security import Vault
from imap_migration_hub.worker import Engines, JobRunner, Worker, backoff_seconds

from .conftest import FakeClock, ImapServer, endpoint, public_resolver
from .test_engines_integration import append, count, mail

SECRET = "Pa$$w0rd-that-must-not-leak"


class FakeEngine:
    name = "fake"

    def __init__(self, behaviour: Callable[[RunContext], Progress]) -> None:
        self.behaviour = behaviour
        self.calls: list[tuple[Endpoint, Endpoint | None]] = []

    def migrate(self, source: Endpoint, target: Endpoint, ctx: RunContext) -> Progress:
        self.calls.append((source, target))
        return self.behaviour(ctx)

    def clean(self, mailbox: Endpoint, options: CleanOptions, archive_dir: Path, ctx: RunContext) -> Progress:
        self.calls.append((mailbox, None))
        assert options.before == "2024-01-01"
        return self.behaviour(ctx)


def ok(ctx: RunContext) -> Progress:
    ctx.log(f"copying with password {SECRET} LOGIN user {SECRET}")
    ctx.report(Progress(total=2, done=2))
    return Progress(total=2, done=2, bytes=10)


def fail(transient: bool, code: int | None = None) -> Callable[[RunContext], Progress]:
    def run(ctx: RunContext) -> Progress:
        raise EngineError(f"boom {SECRET}", transient=transient, code=code)

    return run


def queued_job(
    store: Store,
    vault: Vault,
    mode: Mode = Mode.RUN,
    kind: JobKind = JobKind.MIGRATE,
    host: str = "imap.example.com",
    options: dict[str, object] | None = None,
) -> Job:
    dst = endpoint("b@b.pl", SECRET, "imap.b.pl") if kind is JobKind.MIGRATE else None
    batch_id = store.create_batch(
        "t", kind, "admin", [(2, endpoint("a@a.pl", SECRET, host), dst)], vault.encrypt, options or {}
    )
    store.enqueue(batch_id, mode)
    job = store.claim("w", 60, 5)
    assert job is not None
    return job


def runner(
    settings: Settings,
    store: Store,
    vault: Vault,
    engine: FakeEngine,
    clock: FakeClock,
    resolver: Callable[[str, int], list[str]] = public_resolver,
) -> JobRunner:
    engines = Engines(imapsync=ImapsyncEngine("/nonexistent"), python=engine, cleaner=engine)
    return JobRunner(
        replace(settings, engine="python"),
        store,
        vault,
        engines,
        "w",
        resolver=resolver,
        clock=clock,
        heartbeat_seconds=0.05,
    )


def test_backoff_grows_and_is_capped() -> None:
    assert 8 <= backoff_seconds(1, 10) <= 12
    assert 32 <= backoff_seconds(3, 10) <= 48
    assert backoff_seconds(30, 10) <= 3600 * 1.2
    assert backoff_seconds(1, 1) >= 1


def test_success_wipes_credentials_and_redacts_logs(
    settings: Settings, store: Store, vault: Vault, clock: FakeClock
) -> None:
    engine = FakeEngine(ok)
    job = queued_job(store, vault)
    assert runner(settings, store, vault, engine, clock).run(job) is Status.DONE
    src, dst = engine.calls[0]
    assert src.password == SECRET  # the engine got the decrypted password
    assert dst is not None
    assert dst.user == "b@b.pl"
    done = store.get_job(job.id)
    assert done is not None
    assert done.status is Status.DONE
    assert done.progress.done == 2
    assert done.engine == "fake"
    assert not done.has_credentials
    assert store.get_batch(job.batch_id).credentials_wiped_at is not None  # type: ignore[union-attr]
    log_file = settings.logs_dir / f"job-{job.id}.log"
    content = log_file.read_text()
    assert SECRET not in content
    assert SECRET not in done.log_tail
    assert "Credentials erased" in done.log_tail
    assert log_file.stat().st_mode & 0o777 == 0o600
    assert list(settings.work_dir.iterdir()) == []  # private work dir removed


def test_dry_run_keeps_credentials(settings: Settings, store: Store, vault: Vault, clock: FakeClock) -> None:
    job = queued_job(store, vault, Mode.DRY)
    assert runner(settings, store, vault, FakeEngine(ok), clock).run(job) is Status.DONE
    assert store.get_job(job.id).has_credentials  # type: ignore[union-attr]


def test_wipe_can_be_disabled(settings: Settings, store: Store, vault: Vault, clock: FakeClock) -> None:
    job = queued_job(store, vault)
    r = runner(replace(settings, wipe_after_success=False), store, vault, FakeEngine(ok), clock)
    assert r.run(job) is Status.DONE
    assert store.get_job(job.id).has_credentials  # type: ignore[union-attr]


def test_transient_error_is_retried_then_fails(
    settings: Settings, store: Store, vault: Vault, clock: FakeClock
) -> None:
    engine = FakeEngine(fail(transient=True, code=10))
    r = runner(settings, store, vault, engine, clock)
    job = queued_job(store, vault)
    for attempt in range(1, settings.max_attempts):
        assert r.run(job) is Status.RETRY
        waiting = store.get_job(job.id)
        assert waiting is not None
        assert waiting.exit_code == 10
        assert waiting.next_run_at is not None
        assert waiting.next_run_at > clock()
        assert "boom" in (waiting.error or "")
        assert SECRET not in (waiting.error or "")  # error messages are redacted before they reach the UI
        clock.advance(4000)
        claimed = store.claim("w", 60, 5)
        assert claimed is not None
        assert claimed.attempts == attempt + 1
        job = claimed
    assert r.run(job) is Status.FAILED
    final = store.get_job(job.id)
    assert final is not None
    assert "gave up after 3 attempts" in (final.error or "")
    assert SECRET not in (final.error or "")
    assert final.has_credentials  # kept so the operator can retry after fixing the cause
    assert SECRET not in (settings.logs_dir / f"job-{job.id}.log").read_text()


def test_permanent_error_needs_attention(settings: Settings, store: Store, vault: Vault, clock: FakeClock) -> None:
    job = queued_job(store, vault)
    assert (
        runner(settings, store, vault, FakeEngine(fail(transient=False, code=16)), clock).run(job)
        is Status.NEEDS_ATTENTION
    )
    assert store.get_job(job.id).attempts == 1  # type: ignore[union-attr]


def test_unexpected_exception_is_retried(settings: Settings, store: Store, vault: Vault, clock: FakeClock) -> None:
    def crash(ctx: RunContext) -> Progress:
        raise KeyError("bug")

    job = queued_job(store, vault)
    assert runner(settings, store, vault, FakeEngine(crash), clock).run(job) is Status.RETRY
    assert "internal error: KeyError" in (store.get_job(job.id).error or "")  # type: ignore[union-attr]


def test_cancel_while_running(settings: Settings, store: Store, vault: Vault, clock: FakeClock) -> None:
    job = queued_job(store, vault)

    def slow(ctx: RunContext) -> Progress:
        store.request_cancel(job.batch_id, [job.id])
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            ctx.checkpoint()
            time.sleep(0.02)
        raise AssertionError("cancel was not noticed")

    assert runner(settings, store, vault, FakeEngine(slow), clock).run(job) is Status.CANCELLED
    final = store.get_job(job.id)
    assert final is not None
    assert final.status is Status.CANCELLED
    assert final.has_credentials


def test_lease_lost_discards_result(settings: Settings, store: Store, vault: Vault, clock: FakeClock) -> None:
    job = queued_job(store, vault)

    def stolen(ctx: RunContext) -> Progress:
        with store.connect() as conn:  # another worker's reaper took the job back
            conn.execute("UPDATE jobs SET status='retry', lease_owner=NULL WHERE id=?", (job.id,))
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            ctx.checkpoint()
            time.sleep(0.02)
        raise AssertionError("lost lease was not noticed")

    assert runner(settings, store, vault, FakeEngine(stolen), clock).run(job) is Status.CANCELLED
    assert store.get_job(job.id).status is Status.RETRY  # type: ignore[union-attr]
    assert "Lease lost" in (settings.logs_dir / f"job-{job.id}.log").read_text()


def test_egress_rechecked_before_connecting(settings: Settings, store: Store, vault: Vault, clock: FakeClock) -> None:
    job = queued_job(store, vault)
    engine = FakeEngine(ok)
    rebinding = runner(settings, store, vault, engine, clock, resolver=lambda h, p: ["10.0.0.1"])
    assert rebinding.run(job) is Status.NEEDS_ATTENTION
    assert engine.calls == []
    assert "egress policy" in (store.get_job(job.id).error or "")  # type: ignore[union-attr]


def test_wiped_credentials(settings: Settings, store: Store, vault: Vault, clock: FakeClock) -> None:
    job = queued_job(store, vault)
    job = replace(job, src_secret=None)
    assert runner(settings, store, vault, FakeEngine(ok), clock).run(job) is Status.NEEDS_ATTENTION


def test_cleanup_job_uses_batch_options(settings: Settings, store: Store, vault: Vault, clock: FakeClock) -> None:
    engine = FakeEngine(ok)
    job = queued_job(store, vault, kind=JobKind.CLEAN, options=CleanOptions(before="2024-01-01").to_dict())
    assert runner(settings, store, vault, engine, clock).run(job) is Status.DONE
    assert engine.calls[0][1] is None


def test_engine_selection(settings: Settings, tmp_path: Path) -> None:
    fake_bin = tmp_path / "imapsync"
    fake_bin.write_text("#!/bin/sh\n")
    fake_bin.chmod(0o755)
    with_binary = Engines.default(replace(settings, imapsync_path=str(fake_bin)))
    assert with_binary.for_migration("auto").name == "imapsync"
    assert with_binary.for_migration("python").name == "python"
    without = Engines.default(replace(settings, imapsync_path=str(tmp_path / "missing")))
    assert without.for_migration("auto").name == "python"  # failover to the built-in engine
    assert without.for_migration("imapsync").name == "imapsync"  # explicit choice is respected
    assert isinstance(without.cleaner, CleanerEngine)


def test_housekeeping(settings: Settings, store: Store, vault: Vault, clock: FakeClock) -> None:
    worker = Worker(settings, store, vault)
    settings.logs_dir.mkdir(parents=True)
    settings.work_dir.mkdir(parents=True)
    old_log = settings.logs_dir / "job-1.log"
    new_log = settings.logs_dir / "job-2.log"
    stale_dir = settings.work_dir / "job-1-abc"
    for path in (old_log, new_log):
        path.write_text("x")
    stale_dir.mkdir()
    (stale_dir / "p1").write_text(SECRET)
    ancient = time.time() - 400 * 86400
    os.utime(old_log, (ancient, ancient))
    os.utime(stale_dir, (ancient, ancient))
    queued_job(store, vault)  # its lease will expire
    clock.advance(120)
    worker.housekeeping()
    assert not old_log.exists()
    assert new_log.exists()
    assert not stale_dir.exists()
    assert store.list_jobs(1)[0].status is Status.RETRY


def test_worker_end_to_end_with_real_imap(
    settings: Settings, vault: Vault, imap_server: Callable[..., ImapServer]
) -> None:
    """Full path: queue -> worker thread -> built-in engine -> real IMAP servers -> done + wiped."""
    src = imap_server(user="old@example.com", password=SECRET)
    dst = imap_server(user="new@example.com", password="dst-pass")
    for i in range(3):
        append(src, "INBOX", mail(f"m{i}"))
    cfg = replace(
        settings,
        allow_private_hosts=True,
        verify_tls=False,
        engine="python",
        worker_concurrency=2,
        allowed_ports=(src.port, dst.port),
    )
    store = Store(cfg.db_path)
    store.init()
    batch_id = store.create_batch("e2e", JobKind.MIGRATE, "admin", [(2, src.endpoint(), dst.endpoint())], vault.encrypt)
    store.enqueue(batch_id, Mode.RUN)
    worker = Worker(cfg, store, vault)
    thread = threading.Thread(target=worker.run_forever, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            job = store.list_jobs(batch_id)[0]
            if job.status.is_terminal:
                break
            time.sleep(0.2)
    finally:
        worker.stop.set()
        thread.join(timeout=30)
    assert job.status is Status.DONE, job.error
    assert job.progress.done == 3
    assert not job.has_credentials
    assert count(dst) == 3
    assert SECRET not in (cfg.logs_dir / f"job-{job.id}.log").read_text()


@pytest.mark.parametrize("mode", [Mode.CHECK, Mode.DRY])
def test_modes_reach_engine(settings: Settings, store: Store, vault: Vault, clock: FakeClock, mode: Mode) -> None:
    seen: list[Mode] = []

    def record(ctx: RunContext) -> Progress:
        seen.append(ctx.mode)
        assert ctx.verify_tls is True
        assert ctx.work_dir.stat().st_mode & 0o777 == 0o700
        return Progress()

    job = queued_job(store, vault, mode)
    runner(settings, store, vault, FakeEngine(record), clock).run(job)
    assert seen == [mode]
