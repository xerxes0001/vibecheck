"""Bounded subprocess protocol shared by every external scanner adapter."""

from __future__ import annotations

from vibecheck.runners._runner_exec import run_tool
from vibecheck.runners._runner_models import Parser, Runner, RunnerContext, ToolResult
from vibecheck.runners._runner_output import (
    allowed_paths_for,
    context_for_root,
    missing_binary_result,
    relative_path,
    require_relative_path,
    resolve_binary,
    scan_targets,
    scanner_targets,
    snapshot_mirror,
)

__all__ = [
    "Parser",
    "Runner",
    "RunnerContext",
    "ToolResult",
    "allowed_paths_for",
    "context_for_root",
    "missing_binary_result",
    "relative_path",
    "require_relative_path",
    "resolve_binary",
    "run_tool",
    "scan_targets",
    "scanner_targets",
    "snapshot_mirror",
]
