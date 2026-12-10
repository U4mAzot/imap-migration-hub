"""Plain data types shared by the web app, the store and the engines."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any


class Security(enum.StrEnum):
    SSL = "ssl"  # implicit TLS, usually port 993
    STARTTLS = "starttls"  # upgrade on port 143

    @property
    def default_port(self) -> int:
        return 993 if self is Security.SSL else 143


class JobKind(enum.StrEnum):
    MIGRATE = "migrate"
    CLEAN = "clean"


class Mode(enum.StrEnum):
    CHECK = "check"  # log in only
    DRY = "dry"  # show what would change
    RUN = "run"  # do it


class Status(enum.StrEnum):
    DRAFT = "draft"  # imported, not started yet
    QUEUED = "queued"
    RUNNING = "running"
    RETRY = "retry"  # transient failure, waiting for the next attempt
    CANCELLING = "cancelling"
    DONE = "done"
    FAILED = "failed"  # retries exhausted
    NEEDS_ATTENTION = "needs_attention"  # permanent problem: wrong password, quota, ...
    CANCELLED = "cancelled"

    @property
    def is_terminal(self) -> bool:
        return self in TERMINAL

    @property
    def is_active(self) -> bool:
        return self in {Status.QUEUED, Status.RUNNING, Status.RETRY, Status.CANCELLING}


TERMINAL = frozenset({Status.DONE, Status.FAILED, Status.NEEDS_ATTENTION, Status.CANCELLED})


@dataclass(frozen=True)
class Endpoint:
    host: str
    port: int
    security: Security
    user: str
    password: str = field(repr=False)

    def label(self) -> str:
        return f"{self.user}@{self.host}:{self.port}"


@dataclass(frozen=True)
class CleanOptions:
    before: str  # YYYY-MM-DD, messages older than this
    since: str | None = None
    min_size_kb: int = 100
    folders: tuple[str, ...] = ("INBOX",)
    all_folders: bool = False
    include_inline: bool = False
    keep_eml_backup: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "before": self.before,
            "since": self.since,
            "min_size_kb": self.min_size_kb,
            "folders": list(self.folders),
            "all_folders": self.all_folders,
            "include_inline": self.include_inline,
            "keep_eml_backup": self.keep_eml_backup,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CleanOptions:
        return cls(
            before=str(data["before"]),
            since=data.get("since") or None,
            min_size_kb=int(data.get("min_size_kb", 100)),
            folders=tuple(data.get("folders") or ("INBOX",)),
            all_folders=bool(data.get("all_folders", False)),
            include_inline=bool(data.get("include_inline", False)),
            keep_eml_backup=bool(data.get("keep_eml_backup", True)),
        )


@dataclass
class Progress:
    """What the engine reports while it runs; stored as JSON on the job."""

    total: int | None = None
    done: int = 0
    skipped: int = 0
    errors: int = 0
    bytes: int = 0
    changed: int = 0  # clean-up: messages rewritten
    items: int = 0  # clean-up: attachments archived
    folder: str | None = None
    note: str | None = None

    @property
    def percent(self) -> int | None:
        if not self.total:
            return None
        return max(0, min(100, round(100 * (self.done + self.skipped) / self.total)))

    def to_dict(self) -> dict[str, Any]:
        return {
            "total": self.total,
            "done": self.done,
            "skipped": self.skipped,
            "errors": self.errors,
            "bytes": self.bytes,
            "changed": self.changed,
            "items": self.items,
            "folder": self.folder,
            "note": self.note,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> Progress:
        data = data or {}
        return cls(
            total=data.get("total"),
            done=int(data.get("done") or 0),
            skipped=int(data.get("skipped") or 0),
            errors=int(data.get("errors") or 0),
            bytes=int(data.get("bytes") or 0),
            changed=int(data.get("changed") or 0),
            items=int(data.get("items") or 0),
            folder=data.get("folder"),
            note=data.get("note"),
        )
