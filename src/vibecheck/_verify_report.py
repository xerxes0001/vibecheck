"""Verify report sorting, summaries, and coverage statuses."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from typing import Final

from vibecheck.anticheat import AntiCheatEvent
from vibecheck.diff import DiffSnapshot
from vibecheck.models import (
    AntiCheatScorecard,
    ScannerKind,
    ScannerState,
    ScannerStatus,
    Severity,
    VerifyEvidenceKind,
    VerifyFinding,
    VerifyStatus,
    VerifySummary,
)

_SEVERITY_ORDER: Final[dict[Severity, int]] = {
    Severity.FIX_NOW: 0, Severity.FIX_SOON: 1, Severity.MINOR: 2,
}


def _verify_sort_key(item: VerifyFinding) -> tuple[object, ...]:
    finding = item.finding
    return (
        _SEVERITY_ORDER.get(finding.severity, 9),
        finding.file is None,
        finding.file or "",
        finding.line is None,
        finding.line or 0,
        finding.canonical_rule_id,
        finding.fingerprint,
        item.status.value,
    )


def _build_summary(findings: Sequence[VerifyFinding]) -> VerifySummary:
    counts = Counter(item.status for item in findings)
    return VerifySummary(
        total=len(findings),
        fixed=counts.get(VerifyStatus.FIXED, 0),
        still_open=counts.get(VerifyStatus.STILL_OPEN, 0),
        new=counts.get(VerifyStatus.NEW, 0),
        cheated=counts.get(VerifyStatus.CHEATED, 0),
    )


def _plural(count: int, singular: str, plural: str) -> str:
    return f"{count} {singular if count == 1 else plural}"


def _build_scorecard(events: Sequence[AntiCheatEvent]) -> AntiCheatScorecard:
    counts = Counter(event.kind for event in events)
    suppression = counts.get(VerifyEvidenceKind.SUPPRESSION, 0)
    swallowed = counts.get(VerifyEvidenceKind.SWALLOWED_EXCEPTION, 0)
    sabotage = counts.get(VerifyEvidenceKind.TEST_SABOTAGE, 0)
    moved = counts.get(VerifyEvidenceKind.MOVED_SECRET, 0)
    total = suppression + swallowed + sabotage + moved
    parts: list[str] = []
    if suppression:
        parts.append(_plural(suppression, "suppression", "suppressions"))
    if swallowed:
        parts.append(_plural(swallowed, "swallowed exception", "swallowed exceptions"))
    if sabotage:
        parts.append(_plural(sabotage, "test sabotage", "test sabotages"))
    if moved:
        parts.append(_plural(moved, "moved secret", "moved secrets"))
    summary = f"Anti-cheat triggered: {', '.join(parts)}." if parts else ""
    return AntiCheatScorecard(
        triggered=total > 0,
        suppression_count=suppression,
        swallowed_exception_count=swallowed,
        test_sabotage_count=sabotage,
        moved_secret_count=moved,
        summary=summary,
    )


def _coverage_statuses(diff: DiffSnapshot | None) -> tuple[ScannerStatus, ...]:
    if diff is None:
        return ()
    if not diff.truncated and not diff.warnings:
        return ()
    reasons = list(diff.warnings)
    if diff.truncated and not reasons:
        reasons.append("a changed file was truncated for analysis")
    return (
        ScannerStatus(
            name="verification-coverage",
            kind=ScannerKind.BUILTIN,
            status=ScannerState.SKIPPED,
            reason="; ".join(dict.fromkeys(reasons)),
            duration_ms=0,
            findings_count=0,
            version="1",
            output_truncated=True,
        ),
    )


