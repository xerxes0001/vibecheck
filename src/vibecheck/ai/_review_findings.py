"""Grounded candidate-to-finding conversion for AI review."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from vibecheck.ai._review_parse import _CANDIDATE_KEYS, _CATEGORY_VALUES, _bounded_text
from vibecheck.ai.selection import SelectedFile
from vibecheck.filesystem import FileIndex, SourceFile
from vibecheck.models import (
    Confidence,
    Finding,
    Severity,
    normalize_relative_path,
    safe_rule_fragment,
)
from vibecheck.redaction import redact_finding


def _line_count(source: SourceFile) -> int:
    return max(1, len(source.text.splitlines()))


def _candidate_finding(
    candidate: object,
    *,
    selected: Sequence[SelectedFile],
    files: FileIndex,
) -> Finding | None:
    if not isinstance(candidate, Mapping):
        return None
    if set(candidate) - _CANDIDATE_KEYS:
        return None
    title_raw = candidate.get("title")
    file_raw = candidate.get("file")
    line_raw = candidate.get("line")
    category_raw = candidate.get("category")
    if not isinstance(title_raw, str) or not title_raw.strip():
        return None
    if not isinstance(file_raw, str) or not isinstance(category_raw, str):
        return None
    category = _CATEGORY_VALUES.get(category_raw.strip().lower())
    if category is None:
        return None
    path = normalize_relative_path(file_raw)
    if path is None or path not in {item.path for item in selected}:
        return None
    try:
        source = files.read(path)
    except FileNotFoundError:
        return None
    if (
        isinstance(line_raw, bool)
        or not isinstance(line_raw, int)
        or not 1 <= line_raw <= _line_count(source)
    ):
        return None
    raw_end = candidate.get("end_line")
    if (
        isinstance(raw_end, bool)
        or not isinstance(raw_end, int)
        or raw_end < line_raw
    ):
        end_line = line_raw
    else:
        end_line = min(raw_end, _line_count(source))
    slug_raw = candidate.get("slug", candidate.get("rule"))
    slug_text = slug_raw[:80] if isinstance(slug_raw, str) else ""
    slug = safe_rule_fragment(slug_text)
    if slug == "unknown":
        slug = f"finding-{line_raw}-{path}"
        slug = safe_rule_fragment(slug)
    severity_raw = candidate.get("severity")
    if severity_raw is None:
        severity = Severity.FIX_SOON
    elif isinstance(severity_raw, str):
        normalized_severity = severity_raw.strip().lower()
        if normalized_severity == "minor":
            severity = Severity.MINOR
        elif normalized_severity in {"fix_now", "fix_soon"}:
            severity = Severity.FIX_SOON
        else:
            return None
    else:
        return None
    lines = source.text.splitlines()
    default_snippet = lines[line_raw - 1].strip() if lines else ""
    snippet = _bounded_text(candidate.get("snippet"), default_snippet)[:500]
    title = _bounded_text(title_raw, "AI review finding")[:200]
    explanation = _bounded_text(
        candidate.get("explanation", candidate.get("plain_explanation")),
        title,
    )
    impact = _bounded_text(
        candidate.get("impact", candidate.get("what_could_happen")),
        "The architectural flaw may let a user perform an action they should not be allowed to perform.",
    )
    remediation = _bounded_text(
        candidate.get("remediation", candidate.get("fix_prompt")),
        "Add an explicit server-side authorization and validation check before carrying out the action.",
    )
    finding = Finding(
        tool="ai",
        rule=slug,
        canonical_rule_id=f"vibecheck.ai.{slug}",
        title=title,
        severity=severity,
        confidence=Confidence.LOW,
        category=category,
        file=path,
        line=line_raw,
        end_line=end_line,
        snippet=snippet,
        plain_explanation=explanation,
        what_could_happen=impact,
        fix_prompt=remediation,
    )
    return redact_finding(finding)

