"""Canonical finding merge and deterministic ordering.

Duplicates are grouped by fingerprint. Findings with no code anchor fall back
to "same canonical rule + same path + overlapping line ranges", because an
anchorless fingerprint cannot distinguish two separate occurrences. Each
group keeps exactly one survivor chosen by source priority, then confidence,
then a stable field comparison. Completion order never affects the result.
"""

from __future__ import annotations

from collections.abc import Iterable

from vibecheck.models import (
    NO_ANCHOR,
    Finding,
    Severity,
    normalize_code_anchor,
)
from vibecheck.rules import (
    CONFIDENCE_RANK,
    canonicalize_finding,
    source_priority,
)

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.FIX_NOW: 3,
    Severity.FIX_SOON: 2,
    Severity.MINOR: 1,
}
_TOOL_FAMILY_RULES: frozenset[str] = frozenset(
    {
        "vibecheck.lens.reliability.missing-outbound-timeout",
        "vibecheck.quality.swallowed-error",
    }
)


def _has_anchor(finding: Finding) -> bool:
    return normalize_code_anchor(finding.snippet, symbol=finding.symbol) != NO_ANCHOR


def _ranges_overlap(first: Finding, second: Finding) -> bool:
    if first.line is None or second.line is None:
        return first.line is None and second.line is None
    first_end = first.end_line if first.end_line is not None else first.line
    second_end = second.end_line if second.end_line is not None else second.line
    return first.line <= second_end and second.line <= first_end


def _winner_key(finding: Finding) -> tuple[object, ...]:
    return (
        -source_priority(finding.tool),
        -CONFIDENCE_RANK.get(finding.confidence, 0),
        -_SEVERITY_RANK.get(finding.severity, 0),
        finding.title,
        finding.snippet,
        finding.rule,
        finding.tool,
        finding.file or "",
        finding.line or 0,
        finding.fingerprint,
    )


def _choose(group: list[Finding]) -> Finding:
    return min(group, key=_winner_key)


def sort_findings(findings: Iterable[Finding]) -> list[Finding]:
    """Sort findings by the frozen output key."""
    return sorted(
        findings,
        key=lambda finding: (
            -_SEVERITY_RANK.get(finding.severity, 0),
            1 if finding.file is None else 0,
            finding.file or "",
            1 if finding.line is None else 0,
            finding.line or 0,
            finding.canonical_rule_id,
            finding.fingerprint,
        ),
    )


def merge_findings(findings: Iterable[Finding]) -> list[Finding]:
    """Collapse duplicate findings and return them in deterministic order."""
    canonical = [canonicalize_finding(finding) for finding in findings]
    groups: list[list[Finding]] = []
    anchored_groups: dict[str, int] = {}

    for finding in canonical:
        if _has_anchor(finding):
            index = anchored_groups.get(finding.fingerprint)
            if index is None and finding.canonical_rule_id in _TOOL_FAMILY_RULES:
                index = next(
                    (
                        candidate_index
                        for candidate_index, group in enumerate(groups)
                        if group[0].canonical_rule_id == finding.canonical_rule_id
                        and group[0].file == finding.file
                        and _ranges_overlap(group[0], finding)
                    ),
                    None,
                )
            if index is None:
                index = len(groups)
                groups.append([finding])
            else:
                groups[index].append(finding)
            anchored_groups.setdefault(finding.fingerprint, index)
            continue

        matched: int | None = None
        for index, group in enumerate(groups):
            other = group[0]
            if _has_anchor(other):
                continue
            if other.canonical_rule_id != finding.canonical_rule_id:
                continue
            if other.file != finding.file:
                continue
            if _ranges_overlap(other, finding):
                matched = index
                break
        if matched is None:
            groups.append([finding])
        else:
            groups[matched].append(finding)

    return sort_findings(_choose(group) for group in groups)


def dedupe_secrets(findings: Iterable[Finding]) -> list[Finding]:
    """Deprecated v1 name kept as a thin wrapper over :func:`merge_findings`."""
    return merge_findings(findings)


__all__ = ["dedupe_secrets", "merge_findings", "sort_findings"]
