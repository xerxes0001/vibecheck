"""Exception types for expected, user-facing VibeCheck failures."""

from __future__ import annotations

__all__ = ["VibeCheckError", "UsageError", "OperationalError"]


class VibeCheckError(Exception):
    """Base class for errors that should be shown to the user without a traceback."""

    exit_code: int = 1

    def __init__(self, message: str = "") -> None:
        super().__init__(message)
        self.message = message


class UsageError(VibeCheckError):
    """Invalid usage, path, or configuration (exit code 2)."""

    exit_code = 2


class OperationalError(VibeCheckError):
    """Unexpected operational or internal failure (exit code 1)."""

    exit_code = 1
