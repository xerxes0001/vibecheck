"""Tests for the core VibeCheck data models."""

from __future__ import annotations

import json
from typing import Any

import pytest

from vibecheck.models import (
    SCHEMA_VERSION,
    CheckKind,
    CheckOutcome,
    CheckStatus,
    Confidence,
    Finding,
    ScanResult,
    Severity,
)

REQUIRED_FINDING_KEYS = {
    "id",
    "tool",
    "rule",
    "title",
    "severity",
    "confidence",
    "file",
    "line",
    "snippet",
    "plain_explanation",
    "what_could_happen",
    "fix_prompt",
}


def make_finding(**overrides: Any) -> Finding:
    data: dict[str, Any] = {
        "id": "vc-0123456789",
        "tool": "ruff",
        "rule": "ruff/F821",
        "title": "Name used before it is defined",
        "severity": "fix_now",
        "confidence": "high",
        "file": "app.py",
        "line": 12,
        "snippet": "return total",
        "plain_explanation": "The code uses a name that was never created.",
        "what_could_happen": "The app crashes when this line runs.",
        "fix_prompt": (
            "In app.py near line 12, a name is used before it is defined. "
            "Fix only this issue, do not change other behaviour, then tell me in "
            "simple words what you changed and how I can test it."
        ),
    }
    data.update(overrides)
    return Finding(**data)


def make_outcome(**overrides: Any) -> CheckOutcome:
    data: dict[str, Any] = {
        "tool": "ruff",
        "kind": "scanner",
        "status": "ran",
    }
    data.update(overrides)
    return CheckOutcome(**data)


def test_finding_required_fields_and_defaults() -> None:
    finding = make_finding()
    assert finding.id == "vc-0123456789"
    assert finding.tool == "ruff"
    assert finding.rule == "ruff/F821"
    assert finding.title == "Name used before it is defined"
    assert finding.severity is Severity.FIX_NOW
    assert finding.confidence is Confidence.HIGH
    assert finding.file == "app.py"
    assert finding.line == 12
    assert finding.snippet == "return total"
    assert finding.plain_explanation == "The code uses a name that was never created."
    assert finding.what_could_happen == "The app crashes when this line runs."
    assert finding.fix_prompt.startswith("In app.py near line 12")
    assert finding.sources == []
    assert finding.category is None
    assert finding.explanation_source == "template"


def test_finding_to_dict_required_and_optional_fields() -> None:
    finding = make_finding(
        sources=["ruff/F821", "own/VC001"],
        category="missing-dependency",
        explanation_source="ollama",
    )
    data = finding.to_dict()
    assert REQUIRED_FINDING_KEYS <= set(data)
    assert set(data) == REQUIRED_FINDING_KEYS | {
        "sources",
        "category",
        "explanation_source",
    }
    assert data["sources"] == ["ruff/F821", "own/VC001"]
    assert data["category"] == "missing-dependency"
    assert data["explanation_source"] == "ollama"

    plain = make_finding().to_dict()
    assert plain["sources"] == []
    assert plain["explanation_source"] == "template"
    assert "category" not in plain


def test_finding_to_dict_is_json_serializable_with_string_enums() -> None:
    finding = make_finding(
        severity=Severity.MINOR,
        confidence=Confidence.POSSIBLE,
        sources=["own/VC003"],
        category="placeholder",
    )
    data = finding.to_dict()
    assert data["severity"] == "minor"
    assert data["confidence"] == "possible"
    assert type(data["severity"]) is str
    assert type(data["confidence"]) is str
    assert json.loads(json.dumps(data)) == data


@pytest.mark.parametrize("line", [0, -1, -100])
def test_finding_line_below_one_rejected(line: int) -> None:
    with pytest.raises(ValueError, match="line"):
        make_finding(line=line)


@pytest.mark.parametrize("line", [True, False, "1", 1.0, None])
def test_finding_line_must_be_int_not_bool_or_other(line: Any) -> None:
    with pytest.raises(TypeError, match="line"):
        make_finding(line=line)


def test_finding_line_one_is_valid() -> None:
    assert make_finding(line=1).line == 1


@pytest.mark.parametrize(
    "value, expected",
    [
        ("fix_now", Severity.FIX_NOW),
        ("fix_soon", Severity.FIX_SOON),
        ("minor", Severity.MINOR),
        (Severity.FIX_SOON, Severity.FIX_SOON),
    ],
)
def test_finding_severity_coercion(value: Any, expected: Severity) -> None:
    assert make_finding(severity=value).severity is expected


@pytest.mark.parametrize(
    "value, expected",
    [
        ("high", Confidence.HIGH),
        ("possible", Confidence.POSSIBLE),
        (Confidence.POSSIBLE, Confidence.POSSIBLE),
    ],
)
def test_finding_confidence_coercion(value: Any, expected: Confidence) -> None:
    assert make_finding(confidence=value).confidence is expected


@pytest.mark.parametrize("value", ["critical", "FIX_NOW", "", None, 1])
def test_finding_invalid_severity_rejected(value: Any) -> None:
    with pytest.raises(TypeError, match="severity"):
        make_finding(severity=value)


@pytest.mark.parametrize("value", ["certain", "HIGH", "", None, 1])
def test_finding_invalid_confidence_rejected(value: Any) -> None:
    with pytest.raises(TypeError, match="confidence"):
        make_finding(confidence=value)


@pytest.mark.parametrize(
    "field",
    [
        "id",
        "tool",
        "rule",
        "title",
        "file",
        "snippet",
        "plain_explanation",
        "what_could_happen",
        "fix_prompt",
    ],
)
def test_finding_string_fields_must_be_strings(field: str) -> None:
    with pytest.raises(TypeError, match=field):
        make_finding(**{field: 123})


@pytest.mark.parametrize(
    "field",
    [
        "id",
        "tool",
        "rule",
        "title",
        "file",
        "fix_prompt",
        "plain_explanation",
        "what_could_happen",
    ],
)
@pytest.mark.parametrize("value", ["", "   "])
def test_finding_empty_required_strings_rejected(field: str, value: str) -> None:
    with pytest.raises(ValueError, match=field):
        make_finding(**{field: value})


@pytest.mark.parametrize("snippet", ["", "   "])
def test_finding_snippet_may_be_empty(snippet: str) -> None:
    assert make_finding(snippet=snippet).snippet == snippet


def test_finding_sources_must_be_list_of_strings_and_is_copied() -> None:
    with pytest.raises(TypeError, match="sources"):
        make_finding(sources="ruff/F821")
    with pytest.raises(TypeError, match="sources"):
        make_finding(sources=["ruff/F821", 1])

    original = ["ruff/F821"]
    finding = make_finding(sources=original)
    original.append("own/VC001")
    assert finding.sources == ["ruff/F821"]


def test_finding_category_and_explanation_source_validation() -> None:
    with pytest.raises(TypeError, match="category"):
        make_finding(category=1)
    with pytest.raises(TypeError, match="explanation_source"):
        make_finding(explanation_source=1)


@pytest.mark.parametrize(
    "status, expected_complete",
    [
        ("ran", True),
        ("not_applicable", True),
        ("skipped", False),
        ("failed", False),
    ],
)
def test_check_outcome_complete_semantics(status: str, expected_complete: bool) -> None:
    outcome = make_outcome(status=status)
    assert outcome.status is CheckStatus(status)
    assert outcome.complete is expected_complete


def test_check_outcome_enum_coercion_and_kind_values() -> None:
    scanner = make_outcome(kind="scanner")
    assert scanner.kind is CheckKind.SCANNER
    own_check = make_outcome(kind=CheckKind.CHECK, status=CheckStatus.NOT_APPLICABLE)
    assert own_check.kind is CheckKind.CHECK
    assert own_check.complete is True
    assert own_check.status is CheckStatus.NOT_APPLICABLE


@pytest.mark.parametrize("value", ["bogus", "RAN", None, 1])
def test_check_outcome_invalid_status_and_kind_rejected(value: Any) -> None:
    with pytest.raises(TypeError, match="status"):
        make_outcome(status=value)
    with pytest.raises(TypeError, match="kind"):
        make_outcome(kind=value)


def test_check_outcome_rejects_non_finding_entries() -> None:
    with pytest.raises(TypeError, match="findings"):
        make_outcome(findings=["not a finding"])


def test_check_outcome_to_dict() -> None:
    finding = make_finding()
    outcome = make_outcome(
        status="failed",
        reason_code="malformed_json",
        reason="The tool output could not be read.",
        findings=[finding],
        version="0.17.8",
        note="partial results kept",
    )
    data = outcome.to_dict()
    assert set(data) == {
        "tool",
        "kind",
        "status",
        "reason_code",
        "reason",
        "findings",
        "version",
        "note",
    }
    assert data["tool"] == "ruff"
    assert data["kind"] == "scanner"
    assert data["status"] == "failed"
    assert data["reason_code"] == "malformed_json"
    assert data["reason"] == "The tool output could not be read."
    assert data["findings"] == [finding.to_dict()]
    assert data["version"] == "0.17.8"
    assert data["note"] == "partial results kept"
    assert outcome.complete is False
    assert json.loads(json.dumps(data)) == data

    default = make_outcome().to_dict()
    assert default["reason_code"] == ""
    assert default["reason"] == ""
    assert default["findings"] == []
    assert default["version"] is None
    assert default["note"] == ""


def test_scan_result_to_dict() -> None:
    finding = make_finding()
    outcome = make_outcome(findings=[finding])
    result = ScanResult(
        scanned_folder="my-app",
        modes={"offline": True, "no_ai": False},
        checks=[outcome],
        findings=[finding],
        warnings=["example warning"],
    )
    data = result.to_dict()
    assert set(data) == {
        "schema_version",
        "vibecheck_version",
        "generated_at",
        "scanned_folder",
        "modes",
        "checks",
        "findings",
        "warnings",
    }
    assert data["schema_version"] == SCHEMA_VERSION == "1"
    assert data["vibecheck_version"] == "0.1.0"
    assert isinstance(data["generated_at"], str) and data["generated_at"]
    assert data["scanned_folder"] == "my-app"
    assert data["modes"] == {"offline": True, "no_ai": False}
    assert data["checks"] == [outcome.to_dict()]
    assert data["findings"] == [finding.to_dict()]
    assert data["warnings"] == ["example warning"]
    assert json.loads(json.dumps(data)) == data

    empty = ScanResult().to_dict()
    assert empty["schema_version"] == SCHEMA_VERSION
    assert empty["scanned_folder"] == ""
    assert empty["checks"] == []
    assert empty["findings"] == []
    assert empty["warnings"] == []
