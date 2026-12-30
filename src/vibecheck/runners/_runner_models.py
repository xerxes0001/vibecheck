"""Runner protocol data models."""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, runtime_checkable

from vibecheck.config import VibeCheckConfig
from vibecheck.filesystem import FileIndex
from vibecheck.models import Finding, ProjectProfile, ScannerState

_READ_CHUNK = 65_536
_POLL_INTERVAL = 0.01
_MAX_DIRECT_TARGETS = 2000
_TERM_GRACE_SECONDS = 0.2
_REASON_LIMIT = 240
_SNIPPET_LIMIT = 512

_KEEP_ENV = (
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "TEMP",
    "TMP",
    "SYSTEMROOT",
    "WINDIR",
    "PATHEXT",
    "COMSPEC",
    "USERPROFILE",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "VIRTUAL_ENV",
)

Parser = Callable[[bytes, Path], list[Finding]]


@dataclass(frozen=True, slots=True, kw_only=True)
class ToolResult:
    """Outcome of one scanner invocation."""

    status: ScannerState
    findings: tuple[Finding, ...] = ()
    reason: str = ""
    returncode: int | None = None
    duration_ms: int = 0
    output_truncated: bool = False


@dataclass(frozen=True, slots=True, kw_only=True)
class RunnerContext:
    """Immutable inputs handed to a runner."""

    root: Path
    profile: ProjectProfile
    config: VibeCheckConfig
    files: FileIndex
    deadline_monotonic: float | None = None
    cancel_event: threading.Event | None = None


@runtime_checkable
class Runner(Protocol):
    """A scanner that inspects a project root and returns findings."""

    name: str
    version: str
    rule_ids: tuple[str, ...]

    def applicability(self, context: RunnerContext) -> str | None: ...

    def run(self, context: RunnerContext) -> ToolResult: ...


