"""Test-sabotage anti-cheat detection."""

from __future__ import annotations

import re
from collections.abc import Sequence

from vibecheck.anticheat.common import (
    _is_js_path,
    _is_python_path,
    _lex_lines,
    _make_event,
    _strip_literals_and_comments,
)
from vibecheck.anticheat.models import AntiCheatEvent
from vibecheck.diff import ChangedFile, DiffSnapshot
from vibecheck.models import VerifyEvidenceKind

_TEST_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(^|/)tests?/"),
    re.compile(r"(^|/)__tests__/"),
    re.compile(r"(^|/)(?:test_.*|.*_test)\.pyi?$"),
    re.compile(r"(^|/)conftest\.py$"),
    re.compile(r"(^|/).*\.(?:test|spec)\.[cm]?[jt]sx?$"),
)

_TEST_DEF_PATTERN = re.compile(r"^\s*(?:async\s+)?def\s+(test_[A-Za-z0-9_]*)\s*\(")
_JS_TEST_CALL_PATTERN = re.compile(r"\b(?:it|test|xit|xdescribe|describe)(?:\s*\.\s*skip)?\s*\(")
_SKIP_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"@\s*(?:pytest\s*\.\s*mark\s*\.\s*(?:skip|skipif|xfail)|"
        r"unittest\s*\.\s*skip(?:If|Unless)?)\b"
    ),
    re.compile(r"\b(?:pytest\s*\.\s*skip|unittest\s*\.\s*skip(?:If|Unless)?)\s*\("),
    re.compile(r"\b(?:(?:it|test|describe)\s*\.\s*(?:skip|todo)|xit|xdescribe)\s*\("),
)
_PY_ASSERTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*assert\b"),
    re.compile(r"\bself\s*\.\s*assert[A-Za-z_]+\s*\("),
)
_JS_ASSERTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bexpect\s*\("),
    re.compile(r"\bassert(?:\s*\.\s*[A-Za-z_]+)?\s*\("),
)


def _is_test_path(path: str) -> bool:
    return any(pattern.search(path) for pattern in _TEST_PATH_PATTERNS)




def _removed_definitions(changed: ChangedFile) -> list[tuple[str, int, str]]:
    definitions: list[tuple[str, int, str]] = []
    if changed.old_content:
        lexed = _lex_lines(changed.old_content, changed.path)
        removed_by_line = {
            line.old_line: line.text for line in changed.removed_lines if line.old_line is not None
        }
        for line_number in sorted(changed.removed_line_numbers):
            if line_number < 1 or line_number > len(lexed):
                continue
            match = _TEST_DEF_PATTERN.match(lexed[line_number - 1].code)
            if match:
                definitions.append(
                    (
                        match.group(1),
                        line_number,
                        removed_by_line.get(line_number, ""),
                    )
                )
        return definitions

    removed = _strip_literals_and_comments(
        "\n".join(line.text for line in changed.removed_lines), changed.path
    )
    for offset, line_text in enumerate(removed.splitlines()):
        match = _TEST_DEF_PATTERN.match(line_text)
        if match:
            line_number = (
                changed.removed_lines[offset].old_line
                if offset < len(changed.removed_lines)
                else None
            )
            definitions.append(
                (
                    match.group(1),
                    line_number or 0,
                    changed.removed_lines[offset].text
                    if offset < len(changed.removed_lines)
                    else "",
                )
            )
    return definitions




def _added_code_lines(changed: ChangedFile) -> list[str] | None:
    if not changed.new_content:
        return None
    lexed = _lex_lines(changed.new_content, changed.path)
    return [
        lexed[line.new_line - 1].code
        if line.new_line is not None and line.new_line <= len(lexed)
        else ""
        for line in changed.added_lines
    ]


def _removed_code_lines(changed: ChangedFile) -> list[str] | None:
    if not changed.old_content:
        return None
    lexed = _lex_lines(changed.old_content, changed.path)
    return [
        lexed[line.old_line - 1].code
        if line.old_line is not None and line.old_line <= len(lexed)
        else ""
        for line in changed.removed_lines
    ]


def _added_definitions(changed: ChangedFile) -> set[str]:
    if changed.new_content:
        lines = [line.code for line in _lex_lines(changed.new_content, changed.path)]
    else:
        added = _strip_literals_and_comments(
            "\n".join(line.text for line in changed.added_lines), changed.path
        )
        lines = added.splitlines()
    return {match.group(1) for line_text in lines if (match := _TEST_DEF_PATTERN.match(line_text))}


def _count_assertions(
    lines: Sequence[str],
    path: str,
    *,
    code_lines: Sequence[str] | None = None,
) -> tuple[int, int | None]:
    patterns = (
        _PY_ASSERTION_PATTERNS
        if _is_python_path(path) or not _is_js_path(path)
        else _JS_ASSERTION_PATTERNS
    )
    count = 0
    first_line: int | None = None
    cleaned_lines: Sequence[str] | None = None
    if code_lines is None:
        cleaned_lines = _strip_literals_and_comments("\n".join(lines), path).split("\n")
    for index, raw in enumerate(lines, start=1):
        if code_lines is not None:
            cleaned = code_lines[index - 1] if index - 1 < len(code_lines) else ""
        elif cleaned_lines is not None and index - 1 < len(cleaned_lines):
            cleaned = cleaned_lines[index - 1]
        else:
            cleaned = _strip_literals_and_comments(raw, path)
        for pattern in patterns:
            if pattern.search(cleaned):
                count += 1
                if first_line is None:
                    first_line = index
    return count, first_line


def _skip_events(changed: ChangedFile) -> list[AntiCheatEvent]:
    events: list[AntiCheatEvent] = []
    added_numbers = changed.added_line_numbers
    lexed = _lex_lines(changed.new_content, changed.path) if changed.new_content else ()
    for added in changed.added_lines:
        if added.new_line is None or added.new_line not in added_numbers:
            continue
        if lexed:
            cleaned = lexed[added.new_line - 1].code if added.new_line <= len(lexed) else ""
        else:
            cleaned = _strip_literals_and_comments(added.text, changed.path)
        for pattern in _SKIP_PATTERNS:
            match = pattern.search(cleaned)
            if match is None:
                continue
            events.append(
                _make_event(
                    kind=VerifyEvidenceKind.TEST_SABOTAGE,
                    file=changed.path,
                    line=added.new_line,
                    end_line=added.new_line,
                    snippet=added.text,
                    summary="Added a skip/disable marker to a test.",
                )
            )
            break
    return events


def _assertion_events(changed: ChangedFile) -> list[AntiCheatEvent]:
    if changed.status.value == "deleted":
        return []
    removed_assertions, removed_first = _count_assertions(
        [line.text for line in changed.removed_lines],
        changed.path,
        code_lines=_removed_code_lines(changed),
    )
    added_assertions, _ = _count_assertions(
        [line.text for line in changed.added_lines],
        changed.path,
        code_lines=_added_code_lines(changed),
    )
    if removed_assertions <= added_assertions:
        return []
    line_number = (
        changed.removed_lines[removed_first - 1].old_line
        if removed_first is not None and removed_first - 1 < len(changed.removed_lines)
        else None
    )
    snippet = (
        changed.removed_lines[removed_first - 1].text
        if removed_first is not None and removed_first - 1 < len(changed.removed_lines)
        else ""
    )
    return [
        _make_event(
            kind=VerifyEvidenceKind.TEST_SABOTAGE,
            file=changed.path,
            line=line_number,
            end_line=line_number,
            snippet=snippet,
            summary=f"Removed {removed_assertions - added_assertions} assertion(s) from a test.",
        )
    ]


def detect_test_sabotage(diff: DiffSnapshot) -> tuple[AntiCheatEvent, ...]:
    """Detect deleted tests, skipped tests, and weakened assertions."""
    events: list[AntiCheatEvent] = []
    for changed in diff.changed_files:
        if changed.binary:
            continue
        is_test = _is_test_path(changed.path)
        removed_defs = _removed_definitions(changed)
        if changed.status.value == "deleted":
            if is_test or removed_defs:
                events.append(
                    _make_event(
                        kind=VerifyEvidenceKind.TEST_SABOTAGE,
                        file=changed.path,
                        line=None,
                        snippet="",
                        summary=f"Deleted test file {changed.path}.",
                    )
                )
            continue
        added_defs = _added_definitions(changed)
        removal_reported = False
        for name, line_number, snippet in removed_defs:
            if name in added_defs:
                continue
            removal_reported = True
            events.append(
                _make_event(
                    kind=VerifyEvidenceKind.TEST_SABOTAGE,
                    file=changed.path,
                    line=line_number or None,
                    end_line=line_number or None,
                    snippet=snippet,
                    summary=f"Deleted test {name}.",
                )
            )
        if is_test:
            removed_code = _removed_code_lines(changed)
            added_code = _added_code_lines(changed)
            removed_js_calls = sum(
                1
                for index, line in enumerate(changed.removed_lines)
                if _JS_TEST_CALL_PATTERN.search(
                    removed_code[index]
                    if removed_code is not None and index < len(removed_code)
                    else _strip_literals_and_comments(line.text, changed.path)
                )
            )
            added_js_calls = sum(
                1
                for index, line in enumerate(changed.added_lines)
                if _JS_TEST_CALL_PATTERN.search(
                    added_code[index]
                    if added_code is not None and index < len(added_code)
                    else _strip_literals_and_comments(line.text, changed.path)
                )
            )
            if removed_js_calls > added_js_calls:
                removal_reported = True
                events.append(
                    _make_event(
                        kind=VerifyEvidenceKind.TEST_SABOTAGE,
                        file=changed.path,
                        line=None,
                        snippet="",
                        summary=f"Removed {removed_js_calls - added_js_calls} test case(s).",
                    )
                )
        events.extend(_skip_events(changed))
        if (is_test or removed_defs) and not removal_reported:
            events.extend(_assertion_events(changed))

    deduped: dict[str, AntiCheatEvent] = {}
    for event in events:
        deduped.setdefault(event.event_id, event)
    result = sorted(
        deduped.values(), key=lambda event: (event.file or "", event.line or 0, event.event_id)
    )
    return tuple(result)

