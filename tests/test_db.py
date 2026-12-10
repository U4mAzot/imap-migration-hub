from __future__ import annotations

import sqlite3
import threading

from imap_migration_hub.db import Store
from imap_migration_hub.models import JobKind, Mode, Progress, Status
from imap_migration_hub.security import Vault

from .conftest import FakeClock, endpoint


def make_batch(
    store: Store, vault: Vault, n: int = 2, host: str = "imap.example.com", kind: JobKind = JobKind.MIGRATE
) -> int:
    rows = [
        (
            i + 2,
            endpoint(f"u{i}@a.pl", f"pw{i}", host),
            endpoint(f"u{i}@b.pl", f"pw{i}b", "imap.b.pl") if kind is JobKind.MIGRATE else None,
        )
        for i in range(n)
    ]
    return store.create_batch("test", kind, "admin", rows, vault.encrypt, {"x": 1})


def test_create_and_read(store: Store, vault: Vault) -> None:
    batch_id = make_batch(store, vault)
    batch = store.get_batch(batch_id)
    assert batch is not None
    assert batch.total == 2
    assert batch.counts == {"draft": 2}
    assert batch.options == {"x": 1}
    jobs = store.list_jobs(batch_id)
    assert [j.line for j in jobs] == [2, 3]
    assert jobs[0].has_credentials
    assert jobs[0].src_secret is not None
    assert "pw0" not in jobs[0].src_secret  # encrypted at rest
    assert vault.decrypt(jobs[0].src_secret) == "pw0"
    conn = sqlite3.connect(store.path)
    try:
        raw = conn.execute("SELECT group_concat(src_secret || dst_secret) FROM jobs").fetchone()[0]
    finally:
        conn.close()
    assert "pw0" not in raw
    assert store.get_batch(999) is None
    assert store.get_job(999) is None
    assert store.list_batches()[0].id == batch_id


def test_database_file_is_private(store: Store) -> None:
    assert store.path.stat().st_mode & 0o777 == 0o600


def test_enqueue_and_claim(store: Store, vault: Vault, clock: FakeClock) -> None:
    batch_id = make_batch(store, vault)
    assert store.claim("w1", 60, 5) is None  # drafts are not runnable
    assert store.enqueue(batch_id, Mode.DRY) == 2
    assert store.enqueue(batch_id, Mode.DRY) == 0  # already queued
    job = store.claim("w1", 60, 5)
    assert job is not None
    assert job.status is Status.RUNNING
    assert job.mode is Mode.DRY
    assert job.attempts == 1
    assert job.lease_owner == "w1"
    assert store.get_batch(batch_id).active == 2  # type: ignore[union-attr]


def test_enqueue_selected_jobs_only(store: Store, vault: Vault) -> None:
    batch_id = make_batch(store, vault, 3)
    ids = [j.id for j in store.list_jobs(batch_id)]
    assert store.enqueue(batch_id, Mode.RUN, [ids[1]]) == 1
    assert store.enqueue(batch_id, Mode.RUN, []) == 0
    assert [j.status for j in store.list_jobs(batch_id)] == [Status.DRAFT, Status.QUEUED, Status.DRAFT]


def test_per_host_limit(store: Store, vault: Vault) -> None:
    a = make_batch(store, vault, 3, host="imap.slow.pl")
    b = make_batch(store, vault, 1, host="imap.fast.pl")
    store.enqueue(a, Mode.RUN)
    store.enqueue(b, Mode.RUN)
    first = store.claim("w", 60, 1)
    second = store.claim("w", 60, 1)
    assert first is not None
    assert second is not None
    assert {first.src_host, second.src_host} == {"imap.slow.pl", "imap.fast.pl"}
    assert store.claim("w", 60, 1) is None  # both hosts are at their limit


def test_retry_waits_for_its_time(store: Store, vault: Vault, clock: FakeClock) -> None:
    batch_id = make_batch(store, vault, 1)
    store.enqueue(batch_id, Mode.RUN)
    job = store.claim("w", 60, 5)
    assert job is not None
    assert store.finish(job.id, "w", Status.RETRY, error="timeout", retry_at=clock() + 100)
    assert store.claim("w", 60, 5) is None
    clock.advance(101)
    again = store.claim("w", 60, 5)
    assert again is not None
    assert again.attempts == 2
    assert again.error == "timeout"


def test_finish_requires_lease(store: Store, vault: Vault) -> None:
    batch_id = make_batch(store, vault, 1)
    store.enqueue(batch_id, Mode.RUN)
    job = store.claim("w1", 60, 5)
    assert job is not None
    assert not store.finish(job.id, "intruder", Status.DONE)
    assert store.finish(
        job.id, "w1", Status.DONE, progress=Progress(done=5), log_tail="ok", engine="python", wipe_credentials=True
    )
    done = store.get_job(job.id)
    assert done is not None
    assert done.status is Status.DONE
    assert done.progress.done == 5
    assert done.engine == "python"
    assert not done.has_credentials
    assert done.finished_at is not None
    store.mark_wiped_if_empty(batch_id)
    assert store.get_batch(batch_id).credentials_wiped_at is not None  # type: ignore[union-attr]


def test_heartbeat(store: Store, vault: Vault, clock: FakeClock) -> None:
    batch_id = make_batch(store, vault, 1)
    store.enqueue(batch_id, Mode.RUN)
    job = store.claim("w", 60, 5)
    assert job is not None
    assert store.heartbeat(job.id, "w", 60, Progress(total=10, done=3), "line") is Status.RUNNING
    current = store.get_job(job.id)
    assert current is not None
    assert current.progress.percent == 30
    assert current.log_tail == "line"
    assert store.heartbeat(job.id, "w", 60, engine="imapsync") is Status.RUNNING  # no progress: keeps the old one
    assert store.get_job(job.id).engine == "imapsync"  # type: ignore[union-attr]
    assert store.get_job(job.id).progress.done == 3  # type: ignore[union-attr]
    assert store.heartbeat(job.id, "other", 60) is None


def test_cancel(store: Store, vault: Vault) -> None:
    batch_id = make_batch(store, vault, 3)
    store.enqueue(batch_id, Mode.RUN)
    running = store.claim("w", 60, 5)
    assert running is not None
    assert store.request_cancel(batch_id) == 3
    statuses = {j.id: j.status for j in store.list_jobs(batch_id)}
    assert statuses[running.id] is Status.CANCELLING
    assert list(statuses.values()).count(Status.CANCELLED) == 2
    assert store.heartbeat(running.id, "w", 60) is Status.CANCELLING
    assert store.request_cancel(batch_id, []) == 0


def test_reaper_requeues_jobs_of_dead_workers(store: Store, vault: Vault, clock: FakeClock) -> None:
    batch_id = make_batch(store, vault, 3)
    store.enqueue(batch_id, Mode.RUN)
    a = store.claim("dead", 60, 5)
    b = store.claim("dead", 60, 5)
    c = store.claim("dead", 60, 5)
    assert a
    assert b
    assert c
    store.request_cancel(batch_id, [c.id])
    with store.connect() as conn:  # b has already used all its attempts
        conn.execute("UPDATE jobs SET attempts=3 WHERE id=?", (b.id,))
    assert store.reap_expired_leases(max_attempts=3) == 0  # leases still valid
    clock.advance(61)
    assert store.reap_expired_leases(max_attempts=3) == 3
    jobs = {j.id: j for j in store.list_jobs(batch_id)}
    assert jobs[a.id].status is Status.RETRY
    assert jobs[a.id].lease_owner is None
    assert jobs[b.id].status is Status.FAILED
    assert jobs[c.id].status is Status.CANCELLED
    assert store.claim("alive", 60, 5) is not None  # a runs again


def test_wipe_batch_credentials(store: Store, vault: Vault) -> None:
    batch_id = make_batch(store, vault, 3)
    store.enqueue(batch_id, Mode.RUN)
    running = store.claim("w", 60, 5)
    assert running is not None
    assert store.wipe_batch_credentials(batch_id) == 2  # the running job keeps its credentials until it ends
    jobs = {j.id: j for j in store.list_jobs(batch_id)}
    others = [j for j in jobs.values() if j.id != running.id]
    assert all(j.status is Status.CANCELLED and not j.has_credentials for j in others)
    assert jobs[running.id].has_credentials
    assert store.get_batch(batch_id).credentials_wiped_at is None  # type: ignore[union-attr]
    store.finish(running.id, "w", Status.DONE)
    store.wipe_batch_credentials(batch_id)
    assert store.get_batch(batch_id).credentials_wiped_at is not None  # type: ignore[union-attr]
    assert store.enqueue(batch_id, Mode.RUN) == 0  # nothing can run without credentials


def test_purge_expired_credentials(store: Store, vault: Vault, clock: FakeClock) -> None:
    old = make_batch(store, vault, 2)
    clock.advance(23 * 3600)
    new = make_batch(store, vault, 1)
    clock.advance(2 * 3600)
    assert store.purge_expired_credentials(ttl_hours=24) == 2
    assert not any(j.has_credentials for j in store.list_jobs(old))
    assert all(j.has_credentials for j in store.list_jobs(new))


def test_delete_batch(store: Store, vault: Vault) -> None:
    batch_id = make_batch(store, vault, 1)
    store.enqueue(batch_id, Mode.RUN)
    job = store.claim("w", 60, 5)
    assert job is not None
    assert not store.delete_batch(batch_id)
    store.finish(job.id, "w", Status.DONE)
    assert store.delete_batch(batch_id)
    assert store.get_batch(batch_id) is None
    assert store.list_jobs(batch_id) == []


def test_cleanup_jobs_need_only_source(store: Store, vault: Vault) -> None:
    batch_id = make_batch(store, vault, 1, kind=JobKind.CLEAN)
    job = store.list_jobs(batch_id)[0]
    assert job.has_credentials
    assert job.dst_user is None
    assert store.enqueue(batch_id, Mode.DRY) == 1


def test_sessions(store: Store, clock: FakeClock) -> None:
    store.create_session("hash1", "admin", "csrf1", hours=1)
    assert store.get_session("hash1") == ("admin", "csrf1")
    assert store.get_session("other") is None
    clock.advance(3601)
    assert store.get_session("hash1") is None
    store.create_session("hash2", "admin", "csrf2", hours=1)  # also purges expired ones
    store.delete_session("hash2")
    assert store.get_session("hash2") is None


def test_login_failures_window(store: Store, clock: FakeClock) -> None:
    for _ in range(3):
        store.record_login_failure("ip:1.2.3.4")
    assert store.login_failures("ip:1.2.3.4", 15) == 3
    clock.advance(16 * 60)
    assert store.login_failures("ip:1.2.3.4", 15) == 0
    store.record_login_failure("ip:1.2.3.4")
    store.clear_login_failures("ip:1.2.3.4")
    assert store.login_failures("ip:1.2.3.4", 15) == 0


def test_audit(store: Store) -> None:
    store.audit("admin", "login.ok", "", "1.2.3.4")
    store.audit("admin", "batch.create", "batch 1")
    entries = store.recent_audit()
    assert [e["action"] for e in entries] == ["batch.create", "login.ok"]
    assert entries[1]["ip"] == "1.2.3.4"


def test_concurrent_claims_never_share_a_job(settings, vault: Vault) -> None:  # type: ignore[no-untyped-def]
    store = Store(settings.db_path)
    store.init()
    batch_id = make_batch(store, vault, 40)
    store.enqueue(batch_id, Mode.RUN)
    claimed: list[int] = []
    lock = threading.Lock()

    def grab(name: str) -> None:
        while True:
            job = store.claim(name, 60, 100)
            if job is None:
                return
            with lock:
                claimed.append(job.id)

    threads = [threading.Thread(target=grab, args=(f"w{i}",)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(claimed) == 40
    assert len(set(claimed)) == 40
