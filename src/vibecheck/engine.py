"""Deterministic parallel scan engine."""

from __future__ import annotations

from pathlib import Path

from vibecheck._engine_pipeline import run_scan_pipeline
from vibecheck._engine_summary import (
    _apply_overrides,
    _build_readiness,
    _build_summary,
    build_profile,
)
from vibecheck.checks import Check
from vibecheck.config import ScanOverrides, VibeCheckConfig
from vibecheck.models import ScanReport
from vibecheck.runners import all_runners as default_runners
from vibecheck.runners.base import Runner


def run_scan(
    target: Path,
    *,
    config: VibeCheckConfig,
    overrides: ScanOverrides | None = None,
    ai_reviewer: object | None = None,
    checks: list[Check] | tuple[Check, ...] | None = None,
    runners: list[Runner] | tuple[Runner, ...] | None = None,
    lenses: tuple[str, ...] = (),
) -> ScanReport:
    """Scan *target* and return a complete, immutable scan report."""
    return run_scan_pipeline(
        target,
        config=config,
        overrides=overrides,
        ai_reviewer=ai_reviewer,
        checks=checks,
        runners=runners,
        lenses=lenses,
        default_runners_factory=default_runners,
    )


__all__ = ["_apply_overrides", "_build_readiness", "_build_summary", "build_profile", "run_scan"]
