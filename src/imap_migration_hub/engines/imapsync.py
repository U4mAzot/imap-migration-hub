"""imapsync engine: runs the battle-tested imapsync tool and turns its output into progress.

Passwords go to imapsync through --passfile1/--passfile2 (0600 files in a private directory that
is removed afterwards), never on the command line where `ps` would show them. The command is an
argument list, never a shell string.
"""

from __future__ import annotations

import os
import queue
import re
import shutil
import signal
import subprocess  # nosec B404
import threading
import time
from collections.abc import Sequence
from pathlib import Path

from imap_migration_hub.engines.base import RunContext
from imap_migration_hub.errors import CancelledError, EngineError
from imap_migration_hub.models import Endpoint, Mode, Progress, Security

# Exit codes from imapsync 2.314 (Readonly my $EXIT_...).
EXIT_MEANING: dict[int, tuple[str, bool]] = {
    1: ("unexpected error", True),
    6: ("stopped by a signal", True),
    8: ("PID file error", True),
    10: ("connection failure", True),
    12: ("TLS failure (certificate or protocol)", False),
    16: ("login failed - check the user name and password", False),
    21: ("source subfolder does not exist", False),
    101: ("cannot connect to the source server", True),
    102: ("cannot connect to the destination server", True),
    111: ("finished with errors", True),
    112: ("stopped after too many errors", True),
    113: ("destination mailbox is over quota", False),
    114: ("APPEND errors on the destination", True),
    115: ("FETCH errors on the source", True),
    116: ("cannot create folders on the destination", True),
    117: ("cannot select folders", True),
    118: ("transfer limit exceeded", True),
    119: ("destination rejected a message as a virus", False),
    120: ("cannot set message flags", True),
    121: ("SEARCH errors", True),
    161: ("login failed on the source - check the user name and password", False),
    162: ("login failed on the destination - check the user name and password", False),
}

ETA_RE = re.compile(r"ETA: .*?\s(\d+)/(\d+) msgs left")
COPIED_RE = re.compile(r"^msg (.+?)/\d+ .* copied to ")
STAT_RES = {
    "done": re.compile(r"^Messages transferred\s*:\s*(\d+)"),
    "skipped": re.compile(r"^Messages skipped\s*:\s*(\d+)"),
    "bytes": re.compile(r"^Total bytes transferred\s*:\s*(\d+)"),
    "errors": re.compile(r"^Detected (\d+) errors"),
    "total": re.compile(r"^Host1 Nb messages:\s*(\d+)"),
}
KILL_GRACE_SECONDS = 15


def presets(endpoint: Endpoint, side: str) -> list[str]:
    """imapsync has tuned settings for the big providers (folder mapping, limits, Gmail labels)."""
    host = endpoint.host.lower()
    if host in {"imap.gmail.com", "imap.googlemail.com"}:
        return [f"--gmail{side}"]
    if host in {"outlook.office365.com", "outlook.office.com"}:
        return [f"--office{side}"]
    return []


def build_command(
    binary: str,
    source: Endpoint,
    target: Endpoint,
    mode: Mode,
    work_dir: Path,
    passfile1: Path,
    passfile2: Path,
    *,
    verify_tls: bool,
    io_timeout: float,
) -> list[str]:
    cmd = [binary]
    for side, endpoint, passfile in (("1", source, passfile1), ("2", target, passfile2)):
        cmd += [
            f"--host{side}",
            endpoint.host,
            f"--port{side}",
            str(endpoint.port),
            f"--ssl{side}" if endpoint.security is Security.SSL else f"--tls{side}",
            f"--user{side}",
            endpoint.user,
            f"--passfile{side}",
            str(passfile),
            f"--timeout{side}",
            str(int(io_timeout)),
        ]
        if verify_tls:
            cmd += [f"--sslargs{side}", "SSL_verify_mode=1"]
        cmd += presets(endpoint, side)
    cmd += [
        "--automap",
        "--syncinternaldates",
        "--nolog",
        "--noreleasecheck",
        "--pidfile",
        str(work_dir / "imapsync.pid"),
        "--tmpdir",
        str(work_dir),
    ]
    if mode is Mode.CHECK:
        cmd.append("--justlogin")
    elif mode is Mode.DRY:
        cmd.append("--dry")
    return cmd


def parse_line(line: str, progress: Progress) -> bool:
    """Update progress from one imapsync output line. Returns True when something changed."""
    match = ETA_RE.search(line)
    if match:
        left, total = int(match.group(1)), int(match.group(2))
        progress.total = total
        progress.done = max(progress.done, total - left)
        folder = COPIED_RE.match(line)
        if folder:
            progress.folder = folder.group(1)
        return True
    for key, regex in STAT_RES.items():
        stat = regex.match(line.strip())
        if stat:
            setattr(progress, key, int(stat.group(1)))
            return True
    return False


def _write_secret(path: Path, secret: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(secret)


class ImapsyncEngine:
    name = "imapsync"

    def __init__(self, binary: str = "imapsync") -> None:
        self.binary = binary

    def available(self) -> bool:
        return shutil.which(self.binary) is not None

    def migrate(self, source: Endpoint, target: Endpoint, ctx: RunContext) -> Progress:
        binary = shutil.which(self.binary)
        if binary is None:
            raise EngineError(f"imapsync not found ({self.binary})", transient=False)
        secrets_dir = ctx.work_dir / "secrets"
        secrets_dir.mkdir(mode=0o700)
        pass1, pass2 = secrets_dir / "p1", secrets_dir / "p2"
        try:
            _write_secret(pass1, source.password)
            _write_secret(pass2, target.password)
            cmd = build_command(
                binary,
                source,
                target,
                ctx.mode,
                ctx.work_dir,
                pass1,
                pass2,
                verify_tls=ctx.verify_tls,
                io_timeout=ctx.io_timeout,
            )
            return self._run(cmd, ctx)
        finally:
            for path in (pass1, pass2):
                path.unlink(missing_ok=True)
            shutil.rmtree(secrets_dir, ignore_errors=True)

    def _run(self, cmd: Sequence[str], ctx: RunContext) -> Progress:
        progress = Progress(note="starting imapsync")
        ctx.report(progress)
        env = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HOME": str(ctx.work_dir),
            "LANG": "C.UTF-8",
        }
        # fixed binary, argument list (no shell), minimal environment
        proc = subprocess.Popen(  # nosec B603
            list(cmd),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            cwd=ctx.work_dir,
            env=env,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            start_new_session=True,  # own process group, so a cancel stops imapsync and its children
        )
        lines: queue.Queue[str | None] = queue.Queue()

        def pump() -> None:
            if proc.stdout is None:  # pragma: no cover - always set by stdout=PIPE
                lines.put(None)
                return
            for raw in proc.stdout:
                lines.put(raw.rstrip("\n"))
            lines.put(None)

        reader = threading.Thread(target=pump, name=f"imapsync-{ctx.job_id}", daemon=True)
        reader.start()
        deadline = time.monotonic() + ctx.timeout_seconds
        stop_reason: str | None = None
        try:
            finished = False
            while not finished:
                try:
                    line = lines.get(timeout=1.0)
                except queue.Empty:
                    line = ""
                if line is None:
                    finished = True
                elif line:
                    ctx.log(line)
                    if parse_line(line, progress):
                        progress.note = None
                        ctx.report(progress)
                if stop_reason is None:
                    if ctx.should_stop():
                        stop_reason = "cancelled"
                    elif time.monotonic() > deadline:
                        stop_reason = "timeout"
                    if stop_reason:
                        ctx.log(f"Stopping imapsync ({stop_reason})")
                        self._terminate(proc)
            code = proc.wait(timeout=KILL_GRACE_SECONDS * 2)
        finally:
            if proc.poll() is None:
                self._terminate(proc)
            reader.join(timeout=5)
            if proc.stdout:
                proc.stdout.close()

        if stop_reason == "cancelled":
            raise CancelledError("cancelled by operator")
        if stop_reason == "timeout":
            raise EngineError(f"imapsync did not finish within {int(ctx.timeout_seconds)} s", transient=True)
        if code != 0:
            meaning, transient = EXIT_MEANING.get(code, (f"unknown exit code {code}", True))
            raise EngineError(f"imapsync: {meaning} (exit code {code})", transient=transient, code=code)
        if ctx.mode is Mode.CHECK:
            progress.note = "login OK on both mailboxes"
        return progress

    @staticmethod
    def _terminate(proc: subprocess.Popen[str]) -> None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
            proc.wait(timeout=KILL_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=KILL_GRACE_SECONDS)
        except ProcessLookupError:
            pass
