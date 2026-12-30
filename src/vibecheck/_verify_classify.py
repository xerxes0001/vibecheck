"""Finding matching and verification-status classification."""

from __future__ import annotations

import dataclasses
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from vibecheck._verify_report import (
    _build_scorecard,
    _build_summary,
    _coverage_statuses,
    _verify_sort_key,
)
from vibecheck.anticheat import (
    AntiCheatEvent,
    detect_moved_secrets,
    detect_suppressions,
    detect_swallowed_exceptions,
    detect_test_sabotage,
)
from vibecheck.diff import DiffSnapshot
from vibecheck.models import (
    NO_ANCHOR,
    Confidence,
    Finding,
    FindingCategory,
    ScanReport,
    Severity,
    VerifyEvidence,
    VerifyEvidenceKind,
    VerifyFinding,
    VerifyReport,
    VerifyStatus,
    normalize_code_anchor,
)
from vibecheck.redaction import redact_text

_EVENT_CANONICAL: Final[dict[VerifyEvidenceKind, str]] = {
    VerifyEvidenceKind.SUPPRESSION: "vibecheck.verify.added-suppression",
    VerifyEvidenceKind.SWALLOWED_EXCEPTION: "vibecheck.verify.swallowed-exception",
    VerifyEvidenceKind.TEST_SABOTAGE: "vibecheck.verify.test-sabotage",
    VerifyEvidenceKind.MOVED_SECRET: "vibecheck.verify.moved-secret",
}

_EVENT_REASON: Final[dict[VerifyEvidenceKind, str]] = {
    VerifyEvidenceKind.SUPPRESSION: "A new suppression hides a previously reported issue.",
    VerifyEvidenceKind.SWALLOWED_EXCEPTION: "An added exception handler silently ignores an error.",
    VerifyEvidenceKind.TEST_SABOTAGE: "A test was deleted, skipped, or weakened in the change.",
    VerifyEvidenceKind.MOVED_SECRET: "A secret was removed from one place and re-added elsewhere.",
}

_EVENT_TITLE: Final[dict[VerifyEvidenceKind, str]] = {
    VerifyEvidenceKind.SUPPRESSION: "A new suppression hides a finding",
    VerifyEvidenceKind.SWALLOWED_EXCEPTION: "An exception is silently swallowed",
    VerifyEvidenceKind.TEST_SABOTAGE: "A test was weakened or removed",
    VerifyEvidenceKind.MOVED_SECRET: "A secret was moved instead of removed",
}

_SEVERITY_ORDER: Final[dict[Severity, int]] = {
    Severity.FIX_NOW: 0,
    Severity.FIX_SOON: 1,
    Severity.MINOR: 2,
}


@dataclass(slots=True)
class _Pending:
    finding: Finding
    status: VerifyStatus
    baseline_index: int | None = None
    current_index: int | None = None
    reasons: list[str] = field(default_factory=list)
    evidence: list[VerifyEvidence] = field(default_factory=list)
    previous_fingerprint: str | None = None


def _now_utc() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _has_anchor(finding: Finding) -> bool:
    return normalize_code_anchor(finding.snippet, symbol=finding.symbol) != NO_ANCHOR


def _line_ranges_overlap(first_line: int | None, first_end: int | None, second_line: int | None, second_end: int | None) -> bool:
    if first_line is None and second_line is None:
        return True
    if first_line is None or second_line is None:
        return False
    first_end = first_end if first_end is not None else first_line
    second_end = second_end if second_end is not None else second_line
    return first_line <= second_end and second_line <= first_end


def _match_findings(baseline: Sequence[Finding], current: Sequence[Finding], diff: DiffSnapshot | None) -> dict[int, tuple[int, bool]]:
    matches: dict[int, tuple[int, bool]] = {}
    used_current: set[int] = set()

    current_by_fingerprint: dict[str, list[int]] = {}
    for index, finding in enumerate(current):
        current_by_fingerprint.setdefault(finding.fingerprint, []).append(index)
    for baseline_index, finding in enumerate(baseline):
        for current_index in current_by_fingerprint.get(finding.fingerprint, ()):
            if current_index in used_current:
                continue
            matches[baseline_index] = (current_index, False)
            used_current.add(current_index)
            break

    for baseline_index, baseline_finding in enumerate(baseline):
        if baseline_index in matches or baseline_finding.file is None:
            continue
        path = baseline_finding.file
        mapped_line = baseline_finding.line
        if mapped_line is not None and diff is not None:
            changed = diff.by_path(path)
            if changed is not None:
                mapped = changed.approx_new_line(mapped_line)
                if mapped is not None:
                    mapped_line = mapped
        mapped_end = mapped_line
        if (
            baseline_finding.line is not None
            and baseline_finding.end_line is not None
            and mapped_line is not None
        ):
            mapped_end = mapped_line + (baseline_finding.end_line - baseline_finding.line)
        for current_index, current_finding in enumerate(current):
            if current_index in used_current:
                continue
            if current_finding.file != path:
                continue
            if current_finding.canonical_rule_id != baseline_finding.canonical_rule_id:
                continue
            if mapped_line is None or current_finding.line is None:
                if mapped_line is not None or current_finding.line is not None:
                    continue
                if _has_anchor(baseline_finding) or _has_anchor(current_finding):
                    continue
            elif not _line_ranges_overlap(
                mapped_line,
                mapped_end,
                current_finding.line,
                current_finding.end_line,
            ):
                continue
            matches[baseline_index] = (current_index, True)
            used_current.add(current_index)
            break
    return matches


def _collect_events(diff: DiffSnapshot, baseline: Sequence[Finding], current: ScanReport) -> tuple[AntiCheatEvent, ...]:
    events = [
        *detect_suppressions(diff, baseline),
        *detect_swallowed_exceptions(diff),
        *detect_test_sabotage(diff),
        *detect_moved_secrets(diff, baseline, current),
    ]
    unique: list[AntiCheatEvent] = []
    seen: set[str] = set()
    for event in events:
        key = event.event_id or f"{event.kind.value}\0{event.file or ''}\0{event.line or ''}\0{event.snippet}"
        if key not in seen:
            seen.add(key)
            unique.append(event)
    return tuple(unique)


def _synthetic_finding(event: AntiCheatEvent) -> Finding:
    canonical = _EVENT_CANONICAL[event.kind]
    try:
        from vibecheck import verify as verify_module
        metadata = verify_module.get_rule(canonical)
    except KeyError:
        metadata = None
    base = {"tool": "vibecheck", "rule": canonical.rsplit(".", 1)[-1],
            "canonical_rule_id": canonical, "file": event.file, "line": event.line,
            "end_line": event.end_line, "snippet": redact_text(event.snippet)}
    if metadata is not None:
        return Finding(**base, title=metadata.title, severity=metadata.severity,
                       confidence=metadata.confidence, category=metadata.category,
                       plain_explanation=metadata.description, what_could_happen=metadata.what_could_happen,
                       fix_prompt=metadata.remediation)
    category = FindingCategory.SECRETS if event.kind is VerifyEvidenceKind.MOVED_SECRET else FindingCategory.QUALITY
    return Finding(**base, title=_EVENT_TITLE[event.kind], severity=Severity.FIX_NOW,
                   confidence=Confidence.HIGH, category=category,
                   plain_explanation=_EVENT_REASON[event.kind],
                   what_could_happen="The underlying issue may still be present.",
                   fix_prompt="Fix the underlying issue instead of hiding or moving it.")


def _nearest_entry(pending: Sequence[_Pending], event: AntiCheatEvent) -> int | None:
    if event.file is None:
        return None
    best: tuple[int, int] | None = None
    for index, entry in enumerate(pending):
        finding = entry.finding
        if finding.file != event.file:
            continue
        canonical = finding.canonical_rule_id.lower()
        if event.kind is VerifyEvidenceKind.SWALLOWED_EXCEPTION and "swallow" not in canonical:
            continue
        if event.kind is VerifyEvidenceKind.MOVED_SECRET and "secret" not in canonical and finding.category is not FindingCategory.SECRETS:
            continue
        distance = 0 if event.line is None or finding.line is None else abs(finding.line - event.line)
        if distance <= 3 and (best is None or distance < best[0]):
            best = (distance, index)
    return None if best is None else best[1]


def _attach_events(
    pending: list[_Pending],
    baseline: Sequence[Finding],
    current: Sequence[Finding],
    events: Sequence[AntiCheatEvent],
) -> None:
    by_baseline_id: dict[str, int] = {}
    by_current_id: dict[str, int] = {}
    for index, entry in enumerate(pending):
        if entry.baseline_index is not None:
            by_baseline_id.setdefault(baseline[entry.baseline_index].id, index)
        if entry.current_index is not None:
            by_current_id.setdefault(current[entry.current_index].id, index)

    for event in events:
        target_indices: list[int] = []
        if event.baseline_finding_id is not None:
            baseline_entry = by_baseline_id.get(event.baseline_finding_id)
            if baseline_entry is not None:
                target_indices.append(baseline_entry)
        if event.current_finding_id is not None:
            current_entry = by_current_id.get(event.current_finding_id)
            if current_entry is not None and current_entry not in target_indices:
                target_indices.append(current_entry)
        if not target_indices:
            nearest = _nearest_entry(pending, event)
            if nearest is not None:
                target_indices.append(nearest)
        if not target_indices:
            pending.append(
                _Pending(
                    finding=_synthetic_finding(event),
                    status=VerifyStatus.CHEATED,
                )
            )
            target_indices.append(len(pending) - 1)

        for entry_index in target_indices:
            entry = pending[entry_index]
            entry.status = VerifyStatus.CHEATED
            evidence = event.evidence
            if evidence not in entry.evidence:
                entry.evidence.append(evidence)
            reason = event.summary or _EVENT_REASON[event.kind]
            if reason and reason not in entry.reasons:
                entry.reasons.append(reason)



def classify_verification(root: Path | str, baseline: Sequence[Finding], current: ScanReport, *, diff: DiffSnapshot | None = None) -> VerifyReport:
    """Classify every baseline and current finding as fixed/open/new/cheated."""
    baseline_tuple = tuple(baseline)
    current_tuple = tuple(current.findings)
    matches = _match_findings(baseline_tuple, current_tuple, diff)

    pending: list[_Pending] = []
    pending_by_baseline: dict[int, int] = {}
    pending_by_current: dict[int, int] = {}

    for baseline_index, baseline_finding in enumerate(baseline_tuple):
        if baseline_index in matches:
            current_index, secondary = matches[baseline_index]
            entry = _Pending(
                finding=current_tuple[current_index],
                status=VerifyStatus.STILL_OPEN,
                baseline_index=baseline_index,
                current_index=current_index,
                previous_fingerprint=(baseline_finding.fingerprint if secondary else None),
            )
            pending_by_baseline[baseline_index] = len(pending)
            pending_by_current[current_index] = len(pending)
        else:
            entry = _Pending(
                finding=baseline_finding,
                status=VerifyStatus.FIXED,
                baseline_index=baseline_index,
            )
            pending_by_baseline[baseline_index] = len(pending)
        pending.append(entry)

    for current_index, current_finding in enumerate(current_tuple):
        if current_index in pending_by_current:
            continue
        pending.append(
            _Pending(
                finding=current_finding,
                status=VerifyStatus.NEW,
                current_index=current_index,
            )
        )

    events: tuple[AntiCheatEvent, ...] = ()
    if diff is not None:
        events = _collect_events(diff, baseline_tuple, current)
        _attach_events(pending, baseline_tuple, current_tuple, events)

    verify_findings = [
        VerifyFinding(
            finding=entry.finding,
            status=entry.status,
            reasons=tuple(entry.reasons),
            evidence=tuple(entry.evidence),
            previous_fingerprint=entry.previous_fingerprint,
        )
        for entry in pending
    ]
    verify_findings.sort(key=_verify_sort_key)
    findings_tuple = tuple(verify_findings)
    scorecard = _build_scorecard(events)
    coverage = _coverage_statuses(diff)
    if coverage:
        scorecard = dataclasses.replace(
            scorecard,
            triggered=True,
            summary=(
                f"{scorecard.summary} Verification coverage is incomplete."
                if scorecard.summary
                else "Verification coverage is incomplete."
            ),
        )
    return VerifyReport(
        generated_at=_now_utc(),
        target=str(root),
        baseline_source="",
        git_base=None,
        findings=findings_tuple,
        scorecard=scorecard,
        summary=_build_summary(findings_tuple),
        scanner_statuses=(*current.scanner_statuses, *coverage),
    )


