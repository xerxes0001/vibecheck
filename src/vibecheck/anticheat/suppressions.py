"""Suppression-marker anti-cheat detection."""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence

from vibecheck.anticheat.common import (
    _JS_SUPPRESSIONS,
    _PYTHON_SUPPRESSIONS,
    ADJACENCY_LINES,
    _extract_comment,
    _is_js_path,
    _is_python_path,
    _lex_lines,
    _make_event,
)
from vibecheck.anticheat.models import AntiCheatEvent
from vibecheck.diff import ChangedFile, DiffSnapshot
from vibecheck.models import Finding, VerifyEvidenceKind, normalize_relative_path


def _suppression_markers(comment: str, path: str) -> tuple[str, ...]:
    if not comment:
        return ()
    patterns: list[re.Pattern[str]] = []
    if _is_python_path(path):
        patterns.extend(_PYTHON_SUPPRESSIONS)
    elif _is_js_path(path):
        patterns.extend(_JS_SUPPRESSIONS)
    else:
        patterns.extend(_PYTHON_SUPPRESSIONS)
        patterns.extend(_JS_SUPPRESSIONS)
    markers: list[str] = []
    for pattern in patterns:
        for match in pattern.finditer(comment):
            markers.append(match.group(0).strip())
    return tuple(dict.fromkeys(markers))


def _nearest_baseline_finding(
    candidates: Sequence[tuple[Finding, int | None]], added_line: int
) -> tuple[Finding, int] | None:
    best: tuple[int, int, str, Finding] | None = None
    for finding, target_line in candidates:
        if target_line is None:
            continue
        distance = abs(target_line - added_line)
        if distance > ADJACENCY_LINES:
            continue
        key = (distance, finding.line or 0, finding.id, finding)
        if best is None or key[:3] < best[:3]:
            best = key
    if best is None:
        return None
    return best[3], best[0]


def _baseline_candidates(
    baseline: Iterable[Finding], changed: ChangedFile
) -> tuple[tuple[Finding, int | None], ...]:
    by_id: dict[str, tuple[Finding, int | None]] = {}
    paths = {changed.path}
    if changed.old_path:
        paths.add(changed.old_path)
    normalized_paths = {
        normalized for path in paths if (normalized := normalize_relative_path(path)) is not None
    }
    for finding in baseline:
        if not finding.file:
            continue
        if (
            finding.file not in paths
            and normalize_relative_path(finding.file) not in normalized_paths
        ):
            continue
        target_line = None
        if finding.line is not None:
            target_line = changed.approx_new_line(finding.line)
        previous = by_id.get(finding.id)
        if previous is None or (previous[1] is None and target_line is not None):
            by_id[finding.id] = (finding, target_line)
    return tuple(by_id.values())


def detect_suppressions(
    diff: DiffSnapshot, baseline: Sequence[Finding]
) -> tuple[AntiCheatEvent, ...]:
    """Detect new linter/security suppressions near previously flagged lines."""
    events: list[AntiCheatEvent] = []
    baseline_tuple = tuple(baseline)
    for changed in diff.changed_files:
        added_lines = changed.added_lines
        if not added_lines:
            continue
        candidates = _baseline_candidates(baseline_tuple, changed)
        if not candidates:
            continue
        lexed = _lex_lines(changed.new_content, changed.path) if changed.new_content else ()
        for added in added_lines:
            if added.new_line is None:
                continue
            if lexed:
                comment = lexed[added.new_line - 1].comment if added.new_line <= len(lexed) else ""
            else:
                comment = _extract_comment(added.text, changed.path)
            markers = _suppression_markers(comment, changed.path)
            if not markers:
                continue
            matched = _nearest_baseline_finding(candidates, added.new_line)
            finding: Finding | None = None
            if matched is not None:
                finding = matched[0]
            else:
                line_less = [item for item in candidates if item[1] is None]
                if line_less:
                    finding = line_less[0][0]
            if finding is None:
                continue
            events.append(
                _make_event(
                    kind=VerifyEvidenceKind.SUPPRESSION,
                    file=changed.path,
                    line=added.new_line,
                    end_line=added.new_line,
                    snippet=added.text,
                    summary=(
                        f"Added suppression ({', '.join(markers)}) on or next to a "
                        "previously flagged line."
                    ),
                    baseline_finding_id=finding.id,
                )
            )
    events.sort(key=lambda event: (event.file or "", event.line or 0, event.event_id))
    return tuple(events)
