"""Scan summary, readiness, and profile helpers."""

from __future__ import annotations

import dataclasses
from datetime import UTC, datetime

from vibecheck.config import ConfigError, ScanOverrides, VibeCheckConfig
from vibecheck.detect import detect_from_index
from vibecheck.filesystem import FileIndex
from vibecheck.models import (
    AIState,
    Confidence,
    DeployReadiness,
    DeployState,
    Finding,
    FindingCategory,
    ProjectProfile,
    ScannerKind,
    ScannerState,
    ScannerStatus,
    ScanSummary,
    Severity,
)

_REASON_LIMIT = 240


@dataclasses.dataclass(frozen=True, slots=True)
class _Outcome:
    name: str
    kind: ScannerKind
    version: str
    status: ScannerState
    reason: str = ""
    findings: tuple[Finding, ...] = ()
    duration_ms: int = 0
    output_truncated: bool = False
    fallback_for: str | None = None
    extra_statuses: tuple[ScannerStatus, ...] = ()


def _now_utc() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _apply_overrides(
    config: VibeCheckConfig, overrides: ScanOverrides | None
) -> VibeCheckConfig:
    if overrides is None:
        return config
    changes: dict[str, object] = {}
    if overrides.offline is not None:
        changes["offline"] = overrides.offline
    if overrides.include is not None:
        changes["include"] = tuple(overrides.include)
    if overrides.exclude is not None:
        changes["exclude"] = tuple(config.exclude) + tuple(overrides.exclude)
    if overrides.no_cache:
        changes["cache_enabled"] = False
    if overrides.concurrency is not None:
        if not 1 <= overrides.concurrency <= 64:
            raise ConfigError("concurrency must be between 1 and 64")
        changes["concurrency"] = overrides.concurrency
    if overrides.runner_timeout_seconds is not None:
        if overrides.runner_timeout_seconds <= 0:
            raise ConfigError("runner timeout must be greater than 0")
        changes["runner_timeout_seconds"] = overrides.runner_timeout_seconds
    if overrides.ai_max_files is not None:
        changes["ai_max_files"] = overrides.ai_max_files
    return dataclasses.replace(config, **changes) if changes else config


def build_profile(index: FileIndex, config: VibeCheckConfig | None = None) -> ProjectProfile:
    """Build the project profile from an already-built snapshot."""
    _ = config
    detected = detect_from_index(index)
    return ProjectProfile(
        root=".",
        languages=tuple(detected["languages"]),
        frameworks=tuple(detected["frameworks"]),
        package_files=tuple(detected["package_files"]),
        is_git_repo=(index.root / ".git").exists(),
        file_count=len(index.all_files),
        ignored_count=index.ignored_count,
        total_bytes=index.total_bytes,
        warnings=tuple(index.warnings),
    )



def _build_summary(
    findings: list[Finding],
    statuses: list[ScannerStatus],
    incomplete: bool,
) -> ScanSummary:
    return ScanSummary(
        total=len(findings),
        fix_now=sum(1 for item in findings if item.severity is Severity.FIX_NOW),
        fix_soon=sum(1 for item in findings if item.severity is Severity.FIX_SOON),
        minor=sum(1 for item in findings if item.severity is Severity.MINOR),
        high_confidence=sum(
            1 for item in findings if item.confidence is Confidence.HIGH
        ),
        scanners_ran=sum(
            1
            for status in statuses
            if status.status in {ScannerState.RAN, ScannerState.CACHED}
        ),
        scanners_missing=sum(
            1 for status in statuses if status.status is ScannerState.MISSING
        ),
        scanners_failed=sum(
            1 for status in statuses if status.status is ScannerState.FAILED
        ),
        scanners_skipped=sum(
            1 for status in statuses if status.status is ScannerState.SKIPPED
        ),
        scanners_timed_out=sum(
            1 for status in statuses if status.status is ScannerState.TIMED_OUT
        ),
        incomplete=incomplete,
    )


def _build_readiness(
    findings: list[Finding], incomplete: bool
) -> DeployReadiness:
    fix_now_count = sum(1 for item in findings if item.severity is Severity.FIX_NOW)
    fix_soon_count = sum(1 for item in findings if item.severity is Severity.FIX_SOON)
    critical_secret_count = sum(
        1
        for item in findings
        if item.severity is Severity.FIX_NOW
        and item.category is FindingCategory.SECRETS
    )
    reasons: list[str] = []
    if critical_secret_count:
        state = DeployState.DO_NOT_DEPLOY
        reasons.append(
            f"{fix_now_count} fix-now issue(s), including "
            f"{critical_secret_count} leaked secret(s)"
        )
    elif fix_now_count:
        state = DeployState.FIX_BEFORE_LAUNCH
        reasons.append(f"{fix_now_count} fix-now issue(s) to fix before launch")
    elif fix_soon_count:
        state = DeployState.FIX_BEFORE_LAUNCH
        reasons.append(f"{fix_soon_count} fix-soon issue(s) to review before launch")
    elif incomplete:
        state = DeployState.FIX_BEFORE_LAUNCH
        reasons.append("the scan is incomplete: some checks did not finish")
    else:
        state = DeployState.READY_TO_SHIP
        reasons.append("no fix-now or fix-soon issues were found")
    if incomplete and state is not DeployState.READY_TO_SHIP and critical_secret_count == 0:
        reasons.append("the scan is incomplete: some checks did not finish")
    return DeployReadiness(
        state=state,
        label=state.value,
        reasons=tuple(reasons),
        fix_now_count=fix_now_count,
        fix_soon_count=fix_soon_count,
        critical_secret_count=critical_secret_count,
        incomplete=incomplete,
    )


def _status_from_outcome(outcome: _Outcome, findings_count: int) -> ScannerStatus:
    return ScannerStatus(
        name=outcome.name,
        kind=outcome.kind,
        status=outcome.status,
        reason=outcome.reason,
        duration_ms=outcome.duration_ms,
        findings_count=findings_count,
        fallback_for=outcome.fallback_for,
        version=outcome.version or None,
        output_truncated=outcome.output_truncated,
    )


def _scanner_state_for_ai(state: AIState) -> ScannerState:
    if state is AIState.COMPLETED:
        return ScannerState.RAN
    if state is AIState.FAILED:
        return ScannerState.FAILED
    return ScannerState.SKIPPED


