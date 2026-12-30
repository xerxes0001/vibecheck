"""Scan report models."""

from __future__ import annotations

from dataclasses import dataclass

from vibecheck.models.enums import (
    SCHEMA_VERSION,
    AIState,
    DeployState,
    ScannerKind,
    ScannerState,
)
from vibecheck.models.finding import Finding


@dataclass(frozen=True, slots=True, kw_only=True)
class ScannerStatus:
    """What one built-in check or external runner actually did."""

    name: str
    kind: ScannerKind
    status: ScannerState
    reason: str = ""
    duration_ms: int = 0
    findings_count: int = 0
    fallback_for: str | None = None
    version: str | None = None
    output_truncated: bool = False


@dataclass(frozen=True, slots=True, kw_only=True)
class ProjectProfile:
    """What VibeCheck noticed about the target before scanning it."""

    root: str
    languages: tuple[str, ...] = ()
    frameworks: tuple[str, ...] = ()
    package_files: tuple[str, ...] = ()
    is_git_repo: bool = False
    file_count: int = 0
    ignored_count: int = 0
    total_bytes: int = 0
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True, kw_only=True)
class DeployReadiness:
    """The single deploy banner and the reasons behind it."""

    state: DeployState
    label: str
    reasons: tuple[str, ...] = ()
    fix_now_count: int = 0
    fix_soon_count: int = 0
    critical_secret_count: int = 0
    incomplete: bool = False


@dataclass(frozen=True, slots=True, kw_only=True)
class ScanSummary:
    """Counts that let a renderer show the shape of a scan at a glance."""

    total: int = 0
    fix_now: int = 0
    fix_soon: int = 0
    minor: int = 0
    high_confidence: int = 0
    scanners_ran: int = 0
    scanners_missing: int = 0
    scanners_failed: int = 0
    scanners_skipped: int = 0
    scanners_timed_out: int = 0
    incomplete: bool = False


@dataclass(frozen=True, slots=True, kw_only=True)
class AIScanStatus:
    """Status of the optional semantic review layer."""

    requested: bool = False
    dry_run: bool = False
    status: AIState = AIState.DISABLED
    provider: str | None = None
    model: str | None = None
    files_considered: int = 0
    token_estimate: int = 0
    reason: str = ""


@dataclass(frozen=True, slots=True, kw_only=True)
class ScanReport:
    """The complete, immutable result of one scan."""

    schema_version: str = SCHEMA_VERSION
    generated_at: str = ""
    target: str = ""
    profile: ProjectProfile
    findings: tuple[Finding, ...] = ()
    scanner_statuses: tuple[ScannerStatus, ...] = ()
    readiness: DeployReadiness
    summary: ScanSummary
    ai: AIScanStatus = AIScanStatus()
