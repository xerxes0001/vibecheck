"""Moved-secret anti-cheat detection."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence

from vibecheck.anticheat.common import _make_event
from vibecheck.anticheat.models import AntiCheatEvent
from vibecheck.diff import DiffSnapshot
from vibecheck.models import (
    Finding,
    ScanReport,
    VerifyEvidenceKind,
    normalize_relative_path,
)

_PROVIDER_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{12,20}\b"),
    re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,512}\b"),
    re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,512}\b"),
    re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{12,512}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,512}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{16,512}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{16,512}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,512}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,512}\.[A-Za-z0-9_-]{8,512}\.[A-Za-z0-9_-]{8,512}\b"),
)

_KEYED_SECRET = re.compile(
    r"""(?ix)
    (?P<key>(?<![A-Za-z0-9_])[A-Za-z0-9_.-]*
        (?:secret|token|password|passwd|pwd|api[_-]?key|apikey|
           private[_-]?key|access[_-]?key|credential|service[_-]?role)
        [A-Za-z0-9_.-]*)
    \s*[:=]\s*
    (?P<quote>["'`])
    (?P<value>[^"'`\n]{6,512})
    (?P=quote)
    """
)

_UNQUOTED_SECRET = re.compile(
    r"""(?ix)
    (?P<key>(?<![A-Za-z0-9_])[A-Za-z0-9_.-]*
        (?:secret|token|password|passwd|pwd|api[_-]?key|apikey|
           private[_-]?key|access[_-]?key|credential)
        [A-Za-z0-9_.-]*)
    \s*[:=]\s*
    (?P<value>[A-Za-z0-9_./+=-]{8,512})
    """
)

_CREDENTIAL_URL_SECRET = re.compile(
    r"\b[A-Za-z][A-Za-z0-9+.-]{0,20}://[^\s:/@]{1,128}:(?P<value>[^\s@]{4,512})@"
)
_BEARER_SECRET = re.compile(r"\b(?:Bearer|Basic)\s+(?P<value>[A-Za-z0-9._~+/=-]{8,512})")
_QUERY_SECRET = re.compile(
    r"[?&](?:token|key|api[_-]?key|apikey|secret|password|passwd|pwd|auth|"
    r"access[_-]?token|refresh[_-]?token|client[_-]?secret|session|sessionid|"
    r"sig|signature)=(?P<value>[^&#\s]{3,512})",
    re.IGNORECASE,
)
_PUBLIC_ENV_LINE = re.compile(
    r"\b(?:NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|NUXT_PUBLIC_|PUBLIC_)"
    r"(?P<name>[A-Za-z0-9_]+)\b"
    r"""(?:\s*[:=]\s*(?P<quote>["'`])(?P<value>[^"'`\n]{4,512})(?P=quote))?"""
)
_SECRETISH_NAME = re.compile(
    r"(?:SECRET|TOKEN|PRIVATE|PASSWORD|PASSWD|API[_-]?KEY|APIKEY|"
    r"ACCESS[_-]?KEY|SERVICE[_-]?ROLE|CREDENTIAL|AUTH)",
    re.IGNORECASE,
)
_SAFE_SECRET_VALUES = frozenset(
    {
        "changeme",
        "example",
        "password",
        "placeholder",
        "secret",
        "test",
        "todo",
        "undefined",
        "null",
        "none",
    }
)


def _looks_like_placeholder(value: str) -> bool:
    lowered = value.strip().lower()
    if not lowered or lowered in _SAFE_SECRET_VALUES:
        return True
    return lowered.startswith(("your_", "your-", "<", "$", "{", "%"))


def _extract_secret_values(line: str) -> set[str]:
    values: set[str] = set()
    for pattern in _PROVIDER_SECRET_PATTERNS:
        values.update(match.group(0) for match in pattern.finditer(line))
    match = _KEYED_SECRET.search(line)
    if match is not None and not _looks_like_placeholder(match.group("value")):
        values.add(match.group("value"))
    match = _UNQUOTED_SECRET.search(line)
    if match is not None:
        value = match.group("value")
        if not _looks_like_placeholder(value) and not value.startswith(
            ("os.", "process.", "env.", "config.", "settings.", "$")
        ):
            values.add(value)
    match = _CREDENTIAL_URL_SECRET.search(line)
    if match is not None and not _looks_like_placeholder(match.group("value")):
        values.add(match.group("value"))
    match = _BEARER_SECRET.search(line)
    if match is not None and not _looks_like_placeholder(match.group("value")):
        values.add(match.group("value"))
    for match in _QUERY_SECRET.finditer(line):
        value = match.group("value")
        if not _looks_like_placeholder(value):
            values.add(value)
    return values


def _secret_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _is_secret_finding(finding: Finding) -> bool:
    canonical = finding.canonical_rule_id.lower()
    rule = finding.rule.lower()
    return (
        finding.category.value == "secrets"
        or "secret" in canonical
        or "secret" in rule
        or "credential" in canonical
    )


def _path_index_lookup(
    index: dict[str, list[tuple[int | None, Finding]]], file: str
) -> list[tuple[int | None, Finding]]:
    exact = index.get(file)
    if exact:
        return exact
    normalized = normalize_relative_path(file)
    if normalized is None:
        return []
    for key, value in index.items():
        if normalize_relative_path(key) == normalized:
            return value
    return []


def _nearest_secret_finding(
    index: dict[str, list[tuple[int | None, Finding]]],
    file: str,
    line: int | None,
    *,
    tolerance: int = 3,
) -> Finding | None:
    candidates = _path_index_lookup(index, file)
    if not candidates:
        return None
    best: tuple[int, str, Finding] | None = None
    for candidate_line, finding in candidates:
        if line is None or candidate_line is None:
            distance = 0
        else:
            distance = abs(candidate_line - line)
        if distance > tolerance:
            continue
        key = (distance, finding.id, finding)
        if best is None or key[:2] < best[:2]:
            best = key
    return None if best is None else best[2]


def _baseline_secret_index(
    baseline: Sequence[Finding],
) -> tuple[dict[str, list[tuple[int | None, Finding]]], dict[str, Finding]]:
    by_file: dict[str, list[tuple[int | None, Finding]]] = {}
    by_id: dict[str, Finding] = {}
    for finding in baseline:
        if not _is_secret_finding(finding):
            continue
        by_id[finding.id] = finding
        if finding.file:
            by_file.setdefault(finding.file, []).append((finding.line, finding))
    return by_file, by_id


def detect_moved_secrets(
    diff: DiffSnapshot,
    baseline: Sequence[Finding],
    current: ScanReport,
) -> tuple[AntiCheatEvent, ...]:
    """Detect secrets removed from one place and hardcoded somewhere else."""
    baseline_by_file, _ = _baseline_secret_index(baseline)
    current_by_file: dict[str, list[tuple[int | None, Finding]]] = {}
    for finding in current.findings:
        if _is_secret_finding(finding) and finding.file:
            current_by_file.setdefault(finding.file, []).append((finding.line, finding))

    removed: dict[str, tuple[str, int | None, str | None]] = {}
    for changed in diff.changed_files:
        baseline_locations = _path_index_lookup(baseline_by_file, changed.path)
        for line in changed.removed_lines:
            if baseline_by_file and not baseline_locations:
                continue
            hashes = {_secret_hash(value) for value in _extract_secret_values(line.text)}
            if not hashes:
                continue
            nearest = _nearest_secret_finding(
                baseline_by_file,
                changed.path,
                line.old_line,
                tolerance=5,
            )
            if baseline_by_file and baseline_locations and nearest is None:
                continue
            finding_id = nearest.id if nearest is not None else None
            for hash_value in hashes:
                removed.setdefault(hash_value, (changed.path, line.old_line, finding_id))

    events: list[AntiCheatEvent] = []
    seen: set[tuple[str, int | None, str | None, int | None]] = set()
    for changed in diff.changed_files:
        for line in changed.added_lines:
            extracted = _extract_secret_values(line.text)
            hashes = {_secret_hash(value) for value in extracted}
            matched_moved_on_line = False
            for hash_value in sorted(hashes):
                source = removed.get(hash_value)
                if source is None:
                    continue
                source_file, source_line, baseline_id = source
                if source_file == changed.path and source_line == line.new_line:
                    continue
                destination_key = (changed.path, line.new_line, source_file, source_line)
                if destination_key in seen:
                    continue
                seen.add(destination_key)
                matched_moved_on_line = True
                current_match = _nearest_secret_finding(
                    current_by_file, changed.path, line.new_line
                )
                events.append(
                    _make_event(
                        kind=VerifyEvidenceKind.MOVED_SECRET,
                        file=changed.path,
                        line=line.new_line,
                        end_line=line.new_line,
                        snippet=line.text,
                        summary=(
                            f"A credential removed from {source_file}"
                            f"{':' + str(source_line) if source_line else ''} "
                            f"was hardcoded again in {changed.path}"
                            f"{':' + str(line.new_line) if line.new_line else ''}."
                        ),
                        baseline_finding_id=baseline_id,
                        current_finding_id=current_match.id if current_match else None,
                        source_file=source_file,
                        source_line=source_line,
                    )
                )
            if matched_moved_on_line:
                continue
            public_match = _PUBLIC_ENV_LINE.search(line.text)
            if public_match is None:
                continue
            name = public_match.group("name") or ""
            value = public_match.group("value")
            if value is None or _looks_like_placeholder(value):
                continue
            if not _SECRETISH_NAME.search(name) and not extracted:
                continue
            destination_key = (changed.path, line.new_line, None, None)
            if destination_key in seen:
                continue
            seen.add(destination_key)
            current_match = _nearest_secret_finding(current_by_file, changed.path, line.new_line)
            events.append(
                _make_event(
                    kind=VerifyEvidenceKind.MOVED_SECRET,
                    file=changed.path,
                    line=line.new_line,
                    end_line=line.new_line,
                    snippet=line.text,
                    summary=(
                        f"A secret-looking value was added to public environment variable {name}."
                    ),
                    current_finding_id=current_match.id if current_match else None,
                )
            )

    events.sort(key=lambda event: (event.file or "", event.line or 0, event.event_id))
    return tuple(events)
