"""Exception hierarchy. Transient errors are retried by the worker, permanent ones need a human."""

from __future__ import annotations


class HubError(Exception):
    """Base class for all application errors."""


class ConfigError(HubError):
    """Invalid or missing configuration."""


class CsvImportError(HubError):
    """The uploaded CSV cannot be read at all (bad encoding, missing columns, too big)."""


class DestinationNotAllowedError(HubError):
    """A host or port is blocked by the egress policy (SSRF protection)."""


class EngineError(HubError):
    """A migration or clean-up run failed."""

    def __init__(self, message: str, *, transient: bool, code: int | None = None) -> None:
        super().__init__(message)
        self.transient = transient
        self.code = code


class CancelledError(HubError):
    """The job was cancelled by an operator while running."""
