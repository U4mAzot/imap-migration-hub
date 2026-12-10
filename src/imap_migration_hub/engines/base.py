"""What every engine gets from the worker and what it must give back."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from imap_migration_hub.errors import CancelledError
from imap_migration_hub.models import CleanOptions, Endpoint, Mode, Progress


@dataclass
class RunContext:
    job_id: int
    mode: Mode
    work_dir: Path  # private, 0700, deleted after the run
    log: Callable[[str], None]  # redacted line logger
    report: Callable[[Progress], None]  # cheap to call often; the worker throttles writes
    should_stop: Callable[[], bool]
    timeout_seconds: float
    verify_tls: bool = True
    io_timeout: float = 120.0

    def checkpoint(self) -> None:
        if self.should_stop():
            raise CancelledError("cancelled by operator")


class MigrationEngine(Protocol):
    name: str

    def migrate(self, source: Endpoint, target: Endpoint, ctx: RunContext) -> Progress: ...


class CleanEngine(Protocol):
    name: str

    def clean(self, mailbox: Endpoint, options: CleanOptions, archive_dir: Path, ctx: RunContext) -> Progress: ...
