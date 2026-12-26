"""Core data models for VibeCheck findings, check outcomes, and scan results."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from . import __version__

SCHEMA_VERSION = "1"

__all__ = [
    "SCHEMA_VERSION",
    "Severity",
    "Confidence",
    "CheckStatus",
    "CheckKind",
    "Finding",
    "CheckOutcome",
    "ScanResult",
    "utc_now_iso",
]


class Severity(StrEnum):
    """How urgently a finding should be fixed."""

    FIX_NOW = "fix_now"
    FIX_SOON = "fix_soon"
    MINOR = "minor"


class Confidence(StrEnum):
    """How sure VibeCheck is that a finding is real."""

    HIGH = "high"
    POSSIBLE = "possible"


class CheckStatus(StrEnum):
    """Outcome status of one scanner or own check."""

    RAN = "ran"
    SKIPPED = "skipped"
    FAILED = "failed"
    NOT_APPLICABLE = "not_applicable"


class CheckKind(StrEnum):
    """Whether a check is an external scanner or one of VibeCheck's own rules."""

    SCANNER = "scanner"
    CHECK = "check"


def utc_now_iso() -> str:
    """Return the current UTC time as an ISO 8601 string with an explicit offset."""
    return datetime.now(UTC).isoformat(timespec="seconds")


def _require_str(value: object, field_name: str, *, non_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string; got {type(value).__name__}")
    if non_empty and not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    return value


def _require_line(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"line must be an integer >= 1; got {value!r}")
    if value < 1:
        raise ValueError(f"line must be >= 1; got {value}")
    return value


def _coerce_severity(value: object) -> Severity:
    if isinstance(value, Severity):
        return value
    if isinstance(value, str):
        try:
            return Severity(value)
        except ValueError:
            pass
    raise TypeError(f"severity must be one of 'fix_now', 'fix_soon', 'minor'; got {value!r}")


def _coerce_confidence(value: object) -> Confidence:
    if isinstance(value, Confidence):
        return value
    if isinstance(value, str):
        try:
            return Confidence(value)
        except ValueError:
            pass
    raise TypeError(f"confidence must be one of 'high', 'possible'; got {value!r}")


def _coerce_status(value: object) -> CheckStatus:
    if isinstance(value, CheckStatus):
        return value
    if isinstance(value, str):
        try:
            return CheckStatus(value)
        except ValueError:
            pass
    raise TypeError(
        f"status must be one of 'ran', 'skipped', 'failed', 'not_applicable'; got {value!r}"
    )


def _coerce_kind(value: object) -> CheckKind:
    if isinstance(value, CheckKind):
        return value
    if isinstance(value, str):
        try:
            return CheckKind(value)
        except ValueError:
            pass
    raise TypeError(f"kind must be one of 'scanner', 'check'; got {value!r}")


@dataclass
class Finding:
    """One reported problem, using the 12 required guide fields plus optional metadata."""

    id: str
    tool: str
    rule: str
    title: str
    severity: Severity
    confidence: Confidence
    file: str
    line: int
    snippet: str
    plain_explanation: str
    what_could_happen: str
    fix_prompt: str
    sources: list[str] = field(default_factory=list)
    category: str | None = None
    explanation_source: str = "template"

    def __post_init__(self) -> None:
        self.id = _require_str(self.id, "id", non_empty=True)
        self.tool = _require_str(self.tool, "tool", non_empty=True)
        self.rule = _require_str(self.rule, "rule", non_empty=True)
        self.title = _require_str(self.title, "title", non_empty=True)
        self.severity = _coerce_severity(self.severity)
        self.confidence = _coerce_confidence(self.confidence)
        self.file = _require_str(self.file, "file", non_empty=True)
        self.line = _require_line(self.line)
        self.snippet = _require_str(self.snippet, "snippet")
        self.plain_explanation = _require_str(
            self.plain_explanation, "plain_explanation", non_empty=True
        )
        self.what_could_happen = _require_str(
            self.what_could_happen, "what_could_happen", non_empty=True
        )
        self.fix_prompt = _require_str(self.fix_prompt, "fix_prompt", non_empty=True)
        if not isinstance(self.sources, list) or not all(
            isinstance(source, str) for source in self.sources
        ):
            raise TypeError("sources must be a list of strings")
        self.sources = list(self.sources)
        if self.category is not None:
            self.category = _require_str(self.category, "category")
        self.explanation_source = _require_str(self.explanation_source, "explanation_source")

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-ready dictionary for this finding."""
        data: dict[str, Any] = {
            "id": self.id,
            "tool": self.tool,
            "rule": self.rule,
            "title": self.title,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "file": self.file,
            "line": self.line,
            "snippet": self.snippet,
            "plain_explanation": self.plain_explanation,
            "what_could_happen": self.what_could_happen,
            "fix_prompt": self.fix_prompt,
            "sources": list(self.sources),
        }
        if self.category is not None:
            data["category"] = self.category
        data["explanation_source"] = self.explanation_source
        return data


@dataclass
class CheckOutcome:
    """Result of running one scanner or own check."""

    tool: str
    kind: CheckKind
    status: CheckStatus
    reason_code: str = ""
    reason: str = ""
    findings: list[Finding] = field(default_factory=list)
    version: str | None = None
    note: str = ""

    def __post_init__(self) -> None:
        self.tool = _require_str(self.tool, "tool", non_empty=True)
        self.kind = _coerce_kind(self.kind)
        self.status = _coerce_status(self.status)
        self.reason_code = _require_str(self.reason_code, "reason_code")
        self.reason = _require_str(self.reason, "reason")
        if not isinstance(self.findings, list) or not all(
            isinstance(finding, Finding) for finding in self.findings
        ):
            raise TypeError("findings must be a list of Finding")
        self.findings = list(self.findings)
        if self.version is not None:
            self.version = _require_str(self.version, "version")
        self.note = _require_str(self.note, "note")

    @property
    def complete(self) -> bool:
        """Return True only when the check ran or was genuinely not applicable."""
        return self.status in (CheckStatus.RAN, CheckStatus.NOT_APPLICABLE)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-ready dictionary for this check outcome."""
        return {
            "tool": self.tool,
            "kind": self.kind.value,
            "status": self.status.value,
            "reason_code": self.reason_code,
            "reason": self.reason,
            "findings": [finding.to_dict() for finding in self.findings],
            "version": self.version,
            "note": self.note,
        }


@dataclass
class ScanResult:
    """Top-level result of one scan, ready for report generation."""

    schema_version: str = SCHEMA_VERSION
    vibecheck_version: str = __version__
    generated_at: str = field(default_factory=utc_now_iso)
    scanned_folder: str = ""
    modes: dict[str, bool] = field(default_factory=dict)
    checks: list[CheckOutcome] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.schema_version = _require_str(self.schema_version, "schema_version", non_empty=True)
        self.vibecheck_version = _require_str(
            self.vibecheck_version, "vibecheck_version", non_empty=True
        )
        self.generated_at = _require_str(self.generated_at, "generated_at", non_empty=True)
        self.scanned_folder = _require_str(self.scanned_folder, "scanned_folder")
        if not isinstance(self.modes, dict) or not all(
            isinstance(key, str) and isinstance(value, bool) for key, value in self.modes.items()
        ):
            raise TypeError("modes must be a dict[str, bool]")
        self.modes = dict(self.modes)
        if not isinstance(self.checks, list) or not all(
            isinstance(check, CheckOutcome) for check in self.checks
        ):
            raise TypeError("checks must be a list of CheckOutcome")
        self.checks = list(self.checks)
        if not isinstance(self.findings, list) or not all(
            isinstance(finding, Finding) for finding in self.findings
        ):
            raise TypeError("findings must be a list of Finding")
        self.findings = list(self.findings)
        if not isinstance(self.warnings, list) or not all(
            isinstance(warning, str) for warning in self.warnings
        ):
            raise TypeError("warnings must be a list of strings")
        self.warnings = list(self.warnings)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-ready dictionary for the scan result."""
        return {
            "schema_version": self.schema_version,
            "vibecheck_version": self.vibecheck_version,
            "generated_at": self.generated_at,
            "scanned_folder": self.scanned_folder,
            "modes": dict(self.modes),
            "checks": [check.to_dict() for check in self.checks],
            "findings": [finding.to_dict() for finding in self.findings],
            "warnings": list(self.warnings),
        }
