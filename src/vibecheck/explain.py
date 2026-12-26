"""Plain-language rule catalog loading and fix-prompt rendering."""

from __future__ import annotations

import os
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import masking
from .models import Confidence, Severity

__all__ = ["RuleText", "TemplateLibrary", "render_fix_prompt"]

_REQUIRED_FIELDS = (
    "title",
    "severity",
    "confidence",
    "problem",
    "plain_explanation",
    "what_could_happen",
    "category",
)

_PLACEHOLDER_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")

_PLACEHOLDER_DEFAULTS: dict[str, str] = {
    "package": "the affected package",
    "version": "an unknown version",
    "vuln_ids": "a known vulnerability",
    "fix_versions": "a newer fixed version",
}

_MAX_SUBSTITUTION_CHARS = 120


@dataclass(frozen=True)
class RuleText:
    """Plain-language text for one rule from the bundled catalog."""

    title: str
    severity: Severity
    confidence: Confidence
    problem: str
    plain_explanation: str
    what_could_happen: str
    category: str
    unknown: bool = False


def _require_string(entry: Mapping[str, Any], field: str, rule_id: str) -> str:
    value = entry.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Rule {rule_id!r} is missing a non-empty string {field!r}")
    return value


def _parse_catalog(data: Any) -> dict[str, RuleText]:
    if not isinstance(data, dict):
        raise ValueError("Rule catalog must be a TOML table")
    extra_top_level = set(data) - {"rules"}
    if extra_top_level:
        raise ValueError("Rule catalog must contain only a [rules] table")
    raw_rules = data.get("rules")
    if not isinstance(raw_rules, dict) or not raw_rules:
        raise ValueError("Rule catalog must contain a non-empty [rules] table")

    rules: dict[str, RuleText] = {}
    for rule_id, raw_entry in raw_rules.items():
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise ValueError("Rule catalog contains an empty rule ID")
        if not isinstance(raw_entry, dict):
            raise ValueError(f"Rule {rule_id!r} must be a table")
        keys = set(raw_entry)
        missing = set(_REQUIRED_FIELDS) - keys
        if missing:
            raise ValueError(f"Rule {rule_id!r} is missing required fields")
        extra = keys - set(_REQUIRED_FIELDS)
        if extra:
            raise ValueError(f"Rule {rule_id!r} has unknown fields")

        entry: Mapping[str, Any] = raw_entry
        title = _require_string(entry, "title", rule_id)
        problem = _require_string(entry, "problem", rule_id)
        plain_explanation = _require_string(entry, "plain_explanation", rule_id)
        what_could_happen = _require_string(entry, "what_could_happen", rule_id)
        category = _require_string(entry, "category", rule_id)
        severity_raw = _require_string(entry, "severity", rule_id)
        confidence_raw = _require_string(entry, "confidence", rule_id)
        try:
            severity = Severity(severity_raw)
        except ValueError as exc:
            raise ValueError(f"Rule {rule_id!r} has an invalid severity") from exc
        try:
            confidence = Confidence(confidence_raw)
        except ValueError as exc:
            raise ValueError(f"Rule {rule_id!r} has an invalid confidence") from exc

        rules[rule_id] = RuleText(
            title=title,
            severity=severity,
            confidence=confidence,
            problem=problem,
            plain_explanation=plain_explanation,
            what_could_happen=what_could_happen,
            category=category,
        )
    return rules


def _safe_value(value: str) -> str:
    cleaned = masking.mask_secrets(masking.strip_control_chars(value))
    return masking.sanitize_text(cleaned, max_len=_MAX_SUBSTITUTION_CHARS)


def _format_values(metadata: Mapping[str, str] | None) -> dict[str, str]:
    values: dict[str, str] = {}
    if metadata is not None:
        for key, raw in metadata.items():
            raw_value: object = raw
            if not isinstance(raw_value, str):
                continue
            cleaned = _safe_value(raw_value)
            if cleaned:
                values[key] = cleaned
    return values


def _substitute(template: str, values: Mapping[str, str]) -> str:
    def replace(match: re.Match[str]) -> str:
        key = match.group(1)
        if key in values:
            return values[key]
        if key in _PLACEHOLDER_DEFAULTS:
            return _PLACEHOLDER_DEFAULTS[key]
        return match.group(0)

    return _PLACEHOLDER_RE.sub(replace, template)


def _unknown_rule(rule_id: str) -> RuleText:
    safe_id = _safe_value(str(rule_id)) or "unknown"
    return RuleText(
        title=f"Unrecognized rule: {safe_id}",
        severity=Severity.FIX_SOON,
        confidence=Confidence.POSSIBLE,
        problem=(
            "a static check reported a problem that does not have a plain-language template yet"
        ),
        plain_explanation=(
            "A scanner flagged this line using a rule that VibeCheck does not "
            "recognize yet. You should still review the line carefully and "
            "check the rule name with the scanner's documentation or ask "
            "someone you trust."
        ),
        what_could_happen=(
            "It may be harmless, or it may point to a real bug. Because there "
            "is no tailored explanation yet, treat this as a prompt to look at "
            "the code rather than a confirmed problem."
        ),
        category=f"unknown:{safe_id}",
        unknown=True,
    )


class TemplateLibrary:
    """Read-only collection of rule templates loaded from a TOML catalog."""

    def __init__(self, rules: Mapping[str, RuleText]) -> None:
        if not rules:
            raise ValueError("Template library cannot be empty")
        self._rules: dict[str, RuleText] = dict(rules)

    @classmethod
    def load_bundled(cls) -> TemplateLibrary:
        """Load the catalog shipped inside the ``vibecheck`` package."""
        path = Path(__file__).resolve().parent / "rules" / "catalog.toml"
        return cls.from_path(path)

    @classmethod
    def from_path(cls, path: str | os.PathLike[str]) -> TemplateLibrary:
        """Load and validate a catalog TOML file, raising ``ValueError`` on failure."""
        try:
            raw = Path(path).read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise ValueError(f"Could not read rule catalog: {path}") from exc
        try:
            data = tomllib.loads(raw)
        except tomllib.TOMLDecodeError as exc:
            raise ValueError("Rule catalog is not valid TOML") from exc
        return cls(_parse_catalog(data))

    @property
    def rule_ids(self) -> tuple[str, ...]:
        """Return all rule IDs in catalog order."""
        return tuple(self._rules)

    def __len__(self) -> int:
        return len(self._rules)

    def __contains__(self, rule_id: object) -> bool:
        return isinstance(rule_id, str) and rule_id in self._rules

    def resolve(self, rule_id: str, metadata: Mapping[str, str] | None = None) -> RuleText:
        """Return text for *rule_id* with safe placeholder substitution.

        Unknown rules return a generic Fix soon / Possible fallback whose
        category starts with ``unknown:``. Missing metadata, stray braces, and
        unusual metadata values never raise.
        """
        template = self._rules.get(rule_id)
        if template is None:
            return _unknown_rule(rule_id)
        values = _format_values(metadata)
        return RuleText(
            title=_substitute(template.title, values),
            severity=template.severity,
            confidence=template.confidence,
            problem=_substitute(template.problem, values),
            plain_explanation=_substitute(template.plain_explanation, values),
            what_could_happen=_substitute(template.what_could_happen, values),
            category=template.category,
            unknown=False,
        )


def render_fix_prompt(file: str, line: int, problem: str) -> str:
    """Render the exact VibeCheck fix-prompt sentence for one finding."""
    clean_file = file.strip() or "the scanned file"
    clean_problem = problem.strip().rstrip(". ").strip()
    if not clean_problem:
        clean_problem = "a static check reported a problem"
    return (
        f"In {clean_file} near line {line}, {clean_problem}. "
        "Fix only this issue, do not change other behaviour, then tell me in "
        "simple words what you changed and how I can test it."
    )
