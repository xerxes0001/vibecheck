"""Shared pieces for VibeCheck's own checks."""

from __future__ import annotations

from vibecheck.checks._context import (
    _CURRENT_INDEX,
    SKIP_DIRS,
    Check,
    CheckContext,
    CheckResult,
    build_check_context,
    coerce_context,
    fix_prompt_for,
    iter_files,
    line_of,
    make_finding,
)
from vibecheck.filesystem import ScanInterrupted, SourceFile
from vibecheck.graph.extractors.python import parse_python

__all__ = [
    "SKIP_DIRS",
    "_CURRENT_INDEX",
    "Check",
    "CheckContext",
    "CheckResult",
    "ScanInterrupted",
    "SourceFile",
    "build_check_context",
    "coerce_context",
    "fix_prompt_for",
    "iter_files",
    "line_of",
    "make_finding",
    "parse_python",
]
