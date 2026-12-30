"""Filesystem safety exceptions and limits."""

from __future__ import annotations

_READ_CHUNK = 65_536
_BINARY_SNIFF_BYTES = 8192


class ScanInterrupted(RuntimeError):
    """Raised when the scan deadline passes or the scan is cancelled."""

    def __init__(self, *, timed_out: bool) -> None:
        super().__init__("scan timed out" if timed_out else "scan cancelled")
        self.timed_out = timed_out

