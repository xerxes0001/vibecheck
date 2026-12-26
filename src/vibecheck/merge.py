"""Merge raw scanner findings into ranked, deduplicated, explained findings."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from . import masking
from .explain import RuleText, TemplateLibrary, render_fix_prompt
from .ids import finding_id
from .models import CheckKind, CheckOutcome, Confidence, Finding, Severity
from .runners.base import RawFinding, RunnerOutcome

__all__ = ["MergeResult", "merge_outcomes"]

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.FIX_NOW: 0,
    Severity.FIX_SOON: 1,
    Severity.MINOR: 2,
}

_CONFIDENCE_RANK: dict[Confidence, int] = {
    Confidence.HIGH: 0,
    Confidence.POSSIBLE: 1,
}

_TOOL_PRIORITY: dict[str, int] = {
    "vibecheck": 0,
    "gitleaks": 1,
    "semgrep": 2,
    "bandit": 3,
    "ruff": 4,
    "eslint": 5,
    "pip-audit": 6,
    "npm-audit": 7,
}
_UNKNOWN_TOOL_PRIORITY = 99


@dataclass
class MergeResult:
    """Merged check outcomes, ranked findings, and safe warnings."""

    checks: list[CheckOutcome]
    findings: list[Finding]
    warnings: list[str]


@dataclass
class _Candidate:
    outcome_index: int
    tool: str
    rule: str
    title: str
    severity: Severity
    confidence: Confidence
    file: str
    line: int
    end_line: int
    snippet: str
    plain_explanation: str
    what_could_happen: str
    fix_prompt: str
    category: str


def _clean_text(value: object, *, max_len: int = 300) -> str:
    if not isinstance(value, str):
        return ""
    return masking.sanitize_text(masking.mask_secrets(value), max_len=max_len)


def _normalize_category(value: object) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = _clean_text(value.strip(), max_len=80)
    lower = cleaned.lower()
    if lower == "secret" or lower.startswith("secret-") or lower.endswith("-secret"):
        return "secret"
    return cleaned


def _safe_rel_path(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or "\x00" in text:
        return None
    normalized = text.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    if normalized.startswith("/"):
        return None
    if len(normalized) >= 2 and normalized[1] == ":" and normalized[0].isalpha():
        return None
    raw_parts = normalized.split("/")
    if any(part == ".." for part in raw_parts):
        return None
    parts = [part for part in raw_parts if part not in ("", ".")]
    if not parts:
        return None
    rel = "/".join(parts)
    try:
        masked = masking.mask_path(rel)
    except Exception:
        return None
    cleaned = masking.sanitize_text(masked, max_len=300)
    return cleaned or None


def _safe_line(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        return None
    return value


def _safe_end_line(value: object, line: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return line
    if value < line:
        return line
    return value


def _tool_priority(tool: str) -> int:
    return _TOOL_PRIORITY.get(tool.strip().lower(), _UNKNOWN_TOOL_PRIORITY)


def _candidate_key(candidate: _Candidate) -> tuple[int, int, int, str, str, str, int, str]:
    return (
        _SEVERITY_RANK[candidate.severity],
        _CONFIDENCE_RANK[candidate.confidence],
        _tool_priority(candidate.tool),
        candidate.tool.strip().lower(),
        candidate.rule,
        candidate.file,
        candidate.line,
        candidate.title,
    )


def _finding_rank_key(finding: Finding) -> tuple[int, int, str, int, str, str, str]:
    return (
        _SEVERITY_RANK[finding.severity],
        _CONFIDENCE_RANK[finding.confidence],
        finding.file,
        finding.line,
        finding.rule,
        finding.title,
        finding.id,
    )


def _overlaps(left: _Candidate, right: _Candidate) -> bool:
    return left.line <= right.end_line and right.line <= left.end_line


def _convert_raw(
    raw: RawFinding,
    *,
    outcome_index: int,
    library: TemplateLibrary,
    warnings: list[str],
    seen_warnings: set[str],
) -> _Candidate | None:
    def warn(message: str) -> None:
        if message not in seen_warnings:
            seen_warnings.add(message)
            warnings.append(message)

    raw_rule = raw.rule if isinstance(raw.rule, str) else ""
    rule = _clean_text(raw_rule.strip(), max_len=120)
    if not rule:
        warn("Skipped a finding because it had no usable rule identifier.")
        return None

    safe_file = _safe_rel_path(raw.file)
    if safe_file is None:
        warn(f"Skipped a finding from rule '{rule}' because its file path was not safe.")
        return None

    line = _safe_line(raw.line)
    if line is None:
        warn(f"Skipped a finding from rule '{rule}' because its line number was not valid.")
        return None
    end_line = _safe_end_line(raw.end_line, line)

    metadata: dict[str, str] = {}
    if isinstance(raw.metadata, Mapping):
        metadata = {str(key): str(value) for key, value in raw.metadata.items()}

    rule_text: RuleText = library.resolve(rule, metadata)
    if rule_text.unknown:
        warn(f"Rule '{rule}' has no explanation template; a generic explanation was used instead.")

    raw_tool = raw.tool if isinstance(raw.tool, str) else ""
    tool = _clean_text(raw_tool.strip(), max_len=80)
    if not tool:
        tool = rule.split("/", 1)[0] or "unknown"

    severity = Severity(rule_text.severity)
    confidence = Confidence(rule_text.confidence)
    if tool.strip().lower() == "bandit" or rule.startswith("bandit/"):
        if metadata.get("tool_confidence", "").strip().upper() != "HIGH":
            confidence = Confidence.POSSIBLE

    category = _normalize_category(rule_text.category)
    if not category:
        raw_category = raw.category if isinstance(raw.category, str) else ""
        category = _normalize_category(raw_category)

    title = _clean_text(rule_text.title, max_len=200) or "Issue found"
    problem = _clean_text(rule_text.problem, max_len=300) or "something needs to be fixed"
    explanation = _clean_text(rule_text.plain_explanation, max_len=1000) or (
        "This line may cause problems in your app. Review it and fix the issue."
    )
    what_could_happen = _clean_text(rule_text.what_could_happen, max_len=1000) or (
        "This can make your app behave incorrectly or stop working."
    )
    fix_prompt = render_fix_prompt(safe_file, line, problem)
    fix_prompt = _clean_text(fix_prompt, max_len=1000) or fix_prompt

    raw_snippet = raw.snippet if isinstance(raw.snippet, str) else ""
    snippet = masking.mask_line(raw_snippet, max_len=200)

    return _Candidate(
        outcome_index=outcome_index,
        tool=tool,
        rule=rule,
        title=title,
        severity=severity,
        confidence=confidence,
        file=safe_file,
        line=line,
        end_line=end_line,
        snippet=snippet,
        plain_explanation=explanation,
        what_could_happen=what_could_happen,
        fix_prompt=fix_prompt,
        category=category,
    )


def _merge_candidates(
    candidates: list[_Candidate],
) -> list[tuple[Finding, set[int]]]:
    count = len(candidates)
    parent = list(range(count))

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(left: int, right: int) -> None:
        left_root, right_root = find(left), find(right)
        if left_root == right_root:
            return
        if left_root < right_root:
            parent[right_root] = left_root
        else:
            parent[left_root] = right_root

    for i in range(count):
        for j in range(i + 1, count):
            left, right = candidates[i], candidates[j]
            if (
                left.file == right.file
                and left.category == right.category
                and _overlaps(left, right)
            ):
                union(i, j)

    groups: dict[int, list[int]] = {}
    for index in range(count):
        groups.setdefault(find(index), []).append(index)

    merged: list[tuple[Finding, set[int]]] = []
    for indexes in groups.values():
        group = [candidates[index] for index in indexes]
        primary = min(group, key=_candidate_key)
        severity = min((item.severity for item in group), key=lambda s: _SEVERITY_RANK[s])
        confidence = (
            Confidence.HIGH
            if any(item.confidence is Confidence.HIGH for item in group)
            else Confidence.POSSIBLE
        )

        sources: list[str] = []
        for item in [primary, *sorted(group, key=lambda c: (c.rule, c.file, c.line, c.tool))]:
            if item.rule not in sources:
                sources.append(item.rule)

        finding = Finding(
            id=finding_id(
                primary.rule,
                primary.file,
                primary.line,
                primary.title,
                primary.category,
            ),
            tool=primary.tool,
            rule=primary.rule,
            title=primary.title,
            severity=severity,
            confidence=confidence,
            file=primary.file,
            line=primary.line,
            snippet=primary.snippet,
            plain_explanation=primary.plain_explanation,
            what_could_happen=primary.what_could_happen,
            fix_prompt=primary.fix_prompt,
            sources=sources,
            category=primary.category or None,
            explanation_source="template",
        )
        outcome_indexes = {item.outcome_index for item in group}
        merged.append((finding, outcome_indexes))
    return merged


def _safe_check_text(value: object, *, max_len: int = 300) -> str:
    if not isinstance(value, str):
        return ""
    return masking.sanitize_text(masking.mask_secrets(value), max_len=max_len)


def merge_outcomes(
    outcomes: Sequence[RunnerOutcome],
    library: TemplateLibrary | None = None,
) -> MergeResult:
    """Normalize, explain, deduplicate, rank, and associate scanner outcomes."""
    if library is None:
        library = TemplateLibrary.load_bundled()

    warnings: list[str] = []
    seen_warnings: set[str] = set()
    candidates: list[_Candidate] = []
    for outcome_index, outcome in enumerate(outcomes):
        raw_findings = outcome.raw_findings if isinstance(outcome.raw_findings, list) else []
        for raw in raw_findings:
            candidate = _convert_raw(
                raw,
                outcome_index=outcome_index,
                library=library,
                warnings=warnings,
                seen_warnings=seen_warnings,
            )
            if candidate is not None:
                candidates.append(candidate)

    merged = _merge_candidates(candidates)
    findings = sorted((finding for finding, _ in merged), key=_finding_rank_key)

    findings_by_outcome: dict[int, list[Finding]] = {}
    for finding, outcome_indexes in merged:
        for outcome_index in outcome_indexes:
            findings_by_outcome.setdefault(outcome_index, []).append(finding)

    checks: list[CheckOutcome] = []
    for outcome_index, outcome in enumerate(outcomes):
        associated = list(findings_by_outcome.get(outcome_index, []))
        associated.sort(key=_finding_rank_key)
        tool = _safe_check_text(outcome.tool, max_len=80) or "unknown"
        reason = _safe_check_text(outcome.reason, max_len=500)
        checks.append(
            CheckOutcome(
                tool=tool,
                kind=CheckKind(outcome.kind),
                status=outcome.status,
                reason_code=outcome.reason_code,
                reason=reason,
                findings=associated,
                version=outcome.version,
                note=outcome.note,
            )
        )

    return MergeResult(checks=checks, findings=findings, warnings=warnings)
