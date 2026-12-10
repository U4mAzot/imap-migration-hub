from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

from imap_migration_hub.engines.base import RunContext
from imap_migration_hub.engines.imapsync import ImapsyncEngine, build_command, parse_line, presets
from imap_migration_hub.errors import CancelledError, EngineError
from imap_migration_hub.models import Endpoint, Mode, Progress, Security

from .conftest import endpoint

FAKE = f"""#!{sys.executable}
import os, stat, sys, time
args = sys.argv[1:]
def val(name):
    return args[args.index(name) + 1]
for side in ("1", "2"):
    path = val("--passfile" + side)
    print(f"passfile{{side}} mode {{oct(stat.S_IMODE(os.stat(path).st_mode))}} len {{len(open(path).read())}}")
print("ARGS " + " ".join(args), flush=True)
user = val("--user1")
if user.startswith("hang"):
    print("waiting", flush=True)
    time.sleep(120)
for i in range(1, 4):
    print(f"msg INBOX/{{i}} {{{{100}}}} copied to INBOX/{{i}}  1.00 msgs/s  1 KiB/s 1 KiB copied "
          f"ETA: Mon Jan  1 00:00:00 2024  1 s  {{3 - i}}/3 msgs left", flush=True)
print("Messages transferred                    : 3 ")
print("Messages skipped                        : 1")
print("Total bytes transferred                 : 300 (300.000 B)")
print("Detected 0 errors")
if user.startswith("fail"):
    sys.exit(int(user[4:]))
"""

PASSWORD = "Sup3r$ecret-pass"


@pytest.fixture
def fake_imapsync(tmp_path: Path) -> str:
    path = tmp_path / "bin" / "imapsync"
    path.parent.mkdir()
    path.write_text(FAKE)
    path.chmod(0o755)
    return str(path)


def make_ctx(
    tmp_path: Path, mode: Mode = Mode.RUN, stop: list[bool] | None = None, timeout: float = 60
) -> tuple[RunContext, list[str], list[Progress]]:
    work = tmp_path / "work"
    work.mkdir(mode=0o700, exist_ok=True)
    lines: list[str] = []
    reports: list[Progress] = []
    flag = stop if stop is not None else [False]
    ctx = RunContext(
        job_id=1,
        mode=mode,
        work_dir=work,
        log=lines.append,
        report=lambda p: reports.append(Progress.from_dict(p.to_dict())),
        should_stop=lambda: flag[0],
        timeout_seconds=timeout,
    )
    return ctx, lines, reports


def ep(user: str) -> Endpoint:
    return endpoint(user=user, password=PASSWORD)


def test_build_command_never_contains_passwords(tmp_path: Path) -> None:
    src = Endpoint("imap.gmail.com", 993, Security.SSL, "a@gmail.com", PASSWORD)
    dst = Endpoint("outlook.office365.com", 143, Security.STARTTLS, "a@corp.pl", PASSWORD)
    cmd = build_command(
        "imapsync", src, dst, Mode.DRY, tmp_path, tmp_path / "p1", tmp_path / "p2", verify_tls=True, io_timeout=90
    )
    joined = " ".join(cmd)
    assert PASSWORD not in joined
    for expected in (
        "--ssl1",
        "--tls2",
        "--gmail1",
        "--office2",
        "--dry",
        "--automap",
        "--syncinternaldates",
        "--nolog",
        "--noreleasecheck",
        "SSL_verify_mode=1",
        "--timeout1 90",
    ):
        assert expected in joined
    assert "--justlogin" in build_command(
        "x", src, dst, Mode.CHECK, tmp_path, tmp_path, tmp_path, verify_tls=False, io_timeout=10
    )
    plain = build_command("x", src, dst, Mode.RUN, tmp_path, tmp_path, tmp_path, verify_tls=False, io_timeout=10)
    assert "--dry" not in plain
    assert "--justlogin" not in plain
    assert "SSL_verify_mode=1" not in plain


def test_presets() -> None:
    assert presets(endpoint(host="imap.example.com"), "1") == []
    assert presets(endpoint(host="IMAP.GMAIL.COM"), "2") == ["--gmail2"]


def test_parse_line() -> None:
    p = Progress()
    assert parse_line("msg INBOX/5 {1} copied to INBOX/9 ETA: Mon Jan 1 2024  3 s  7/10 msgs left", p)
    assert (p.total, p.done, p.folder) == (10, 3, "INBOX")
    assert parse_line("Messages skipped                        : 4", p)
    assert p.skipped == 4
    assert parse_line("Detected 2 errors", p)
    assert p.errors == 2
    assert parse_line("Host1 Nb messages:                 120 messages", p)
    assert p.total == 120
    assert not parse_line("Host1: connecting...", p)


def test_successful_run(tmp_path: Path, fake_imapsync: str) -> None:
    ctx, lines, reports = make_ctx(tmp_path)
    result = ImapsyncEngine(fake_imapsync).migrate(ep("anna"), ep("anna2"), ctx)
    assert result.done == 3
    assert result.skipped == 1
    assert result.bytes == 300
    assert result.total == 3
    assert any(r.folder == "INBOX" for r in reports)
    output = "\n".join(lines)
    assert "passfile1 mode 0o600 len 16" in output
    assert "passfile2 mode 0o600 len 16" in output
    assert PASSWORD not in output  # not in argv either
    assert not (ctx.work_dir / "secrets").exists()  # password files removed


@pytest.mark.parametrize(
    ("code", "transient", "text"),
    [
        (16, False, "login failed"),
        (162, False, "destination"),
        (113, False, "quota"),
        (10, True, "connection"),
        (111, True, "with errors"),
        (99, True, "unknown exit code 99"),
    ],
)
def test_exit_codes(tmp_path: Path, fake_imapsync: str, code: int, transient: bool, text: str) -> None:
    ctx, _, _ = make_ctx(tmp_path)
    with pytest.raises(EngineError) as info:
        ImapsyncEngine(fake_imapsync).migrate(ep(f"fail{code}"), ep("x"), ctx)
    assert info.value.transient is transient
    assert info.value.code == code
    assert text in str(info.value)
    assert not (ctx.work_dir / "secrets").exists()


def test_check_mode_note(tmp_path: Path, fake_imapsync: str) -> None:
    ctx, _, _ = make_ctx(tmp_path, Mode.CHECK)
    assert ImapsyncEngine(fake_imapsync).migrate(ep("a"), ep("b"), ctx).note == "login OK on both mailboxes"


def test_cancel_stops_the_process(tmp_path: Path, fake_imapsync: str) -> None:
    stop = [False]
    ctx, lines, _ = make_ctx(tmp_path, stop=stop)
    original_log = ctx.log

    def log_and_cancel(line: str) -> None:
        original_log(line)
        if line == "waiting":
            stop[0] = True

    ctx.log = log_and_cancel
    started = time.monotonic()
    with pytest.raises(CancelledError):
        ImapsyncEngine(fake_imapsync).migrate(ep("hang"), ep("b"), ctx)
    assert time.monotonic() - started < 20
    assert "Stopping imapsync (cancelled)" in lines


def test_timeout(tmp_path: Path, fake_imapsync: str) -> None:
    ctx, _, _ = make_ctx(tmp_path, timeout=1)
    with pytest.raises(EngineError, match="did not finish") as info:
        ImapsyncEngine(fake_imapsync).migrate(ep("hang"), ep("b"), ctx)
    assert info.value.transient


def test_missing_binary(tmp_path: Path) -> None:
    engine = ImapsyncEngine(str(tmp_path / "nope"))
    assert not engine.available()
    ctx, _, _ = make_ctx(tmp_path)
    with pytest.raises(EngineError, match="not found") as info:
        engine.migrate(ep("a"), ep("b"), ctx)
    assert not info.value.transient
