"""Tests for the canonical v2 report models."""

from __future__ import annotations

import dataclasses

import pytest

from vibecheck.models import (
    AIScanStatus,
    AIState,
    Confidence,
    DeployReadiness,
    DeployState,
    Finding,
    FindingCategory,
    ScannerKind,
    ScannerState,
    ScannerStatus,
    ScanReport,
    ScanSummary,
    Severity,
    make_finding_id,
    model_to_dict,
    normalize_code_anchor,
    normalize_relative_path,
)


def make_finding(**overrides) -> Finding:
    base = {
        "tool": "vibecheck",
        "rule": "hardcoded-secret",
        "canonical_rule_id": "vibecheck.secrets.hardcoded",
        "title": "Hardcoded secret",
        "severity": Severity.FIX_NOW,
        "confidence": Confidence.HIGH,
        "category": FindingCategory.SECRETS,
        "file": "config.py",
        "line": 3,
        "snippet": 'API_KEY = "AKIA************B3VC"',
        "symbol": "API_KEY",
        "plain_explanation": "A credential is written directly in the code.",
        "what_could_happen": "Anyone who can read the repository can use the key.",
        "fix_prompt": "Load the value from an environment variable.",
    }
    base.update(overrides)
    return Finding(**base)


def test_severity_aliases_serialize_to_new_values():
    assert Severity.FIX_NOW.value == "fix_now"
    assert Severity.HIGH.value == "fix_now"
    assert Severity.CRITICAL.value == "fix_now"
    assert Severity.MEDIUM.value == "fix_soon"
    assert Severity.LOW.value == "minor"
    assert Severity.INFO.value == "minor"
    assert Severity.CRITICAL is Severity.FIX_NOW
    assert [item.value for item in Severity] == ["fix_now", "fix_soon", "minor"]


def test_finding_derives_fingerprint_and_id():
    finding = make_finding()

    assert finding.id == make_finding_id(finding.fingerprint)
    assert finding.id.startswith("vc_")
    assert len(finding.fingerprint) == 64
    assert finding.file == "config.py"


def test_moving_a_snippet_from_line_3_to_30_leaves_id_unchanged():
    original = make_finding()
    moved = dataclasses.replace(original, line=30, end_line=30)

    assert moved.id == original.id
    assert moved.fingerprint == original.fingerprint
    assert moved.line == 30


def test_reformatting_whitespace_leaves_fingerprint_unchanged():
    first = make_finding(snippet="value = call(a, b)", symbol=None)
    second = make_finding(snippet="  value  =  call(a,   b)  ", symbol=None)

    assert first.fingerprint == second.fingerprint


def test_symbol_anchor_wins_over_snippet():
    with_symbol = make_finding(symbol="API_KEY")
    same_symbol_other_snippet = make_finding(
        symbol="API_KEY", snippet="completely different text"
    )

    assert with_symbol.fingerprint == same_symbol_other_snippet.fingerprint


def test_end_line_before_line_raises_value_error():
    with pytest.raises(ValueError):
        make_finding(line=10, end_line=9)


def test_line_zero_is_rejected():
    with pytest.raises(ValueError):
        make_finding(line=0)


def test_finding_without_anchor_uses_no_anchor():
    finding = make_finding(snippet="", symbol=None)

    assert normalize_code_anchor("") == "<no-anchor>"
    assert missing_anchor(finding) == "<no-anchor>"


def missing_anchor(finding: Finding) -> str:
    from vibecheck.models import fingerprint_for

    assert finding.fingerprint == fingerprint_for(finding)
    return normalize_code_anchor(finding.snippet, symbol=finding.symbol)


def test_normalize_relative_path():
    assert normalize_relative_path(None) is None
    assert normalize_relative_path("") is None
    assert normalize_relative_path("./src\\app.py") == "src/app.py"
    assert normalize_relative_path("src//app.py") == "src/app.py"
    assert normalize_relative_path("src/app.py/") == "src/app.py"


def test_normalize_code_anchor_caps_length_and_whitespace():
    long_text = "x" * 2000
    anchor = normalize_code_anchor(long_text)

    assert len(anchor) == 1024
    assert normalize_code_anchor("a\t b\n c") == "a b c"
    assert normalize_code_anchor("x\x00y") == "xy"


def test_model_to_dict_converts_enums_and_tuples():
    report = ScanReport(
        generated_at="2026-12-26T00:00:00Z",
        target=".",
        profile=__import__("vibecheck.models", fromlist=["ProjectProfile"]).ProjectProfile(
            root=".", languages=("python",), package_files=("requirements.txt",)
        ),
        findings=(make_finding(),),
        scanner_statuses=(
            ScannerStatus(
                name="ruff",
                kind=ScannerKind.EXTERNAL,
                status=ScannerState.RAN,
                duration_ms=12,
            ),
        ),
        readiness=DeployReadiness(
            state=DeployState.FIX_BEFORE_LAUNCH,
            label=DeployState.FIX_BEFORE_LAUNCH.value,
            reasons=("1 fix-now issue",),
            fix_now_count=1,
        ),
        summary=ScanSummary(total=1, fix_now=1, scanners_ran=1),
        ai=AIScanStatus(status=AIState.DISABLED),
    )

    payload = model_to_dict(report)

    assert payload["schema_version"] == "2.0"
    assert payload["findings"][0]["severity"] == "fix_now"
    assert payload["profile"]["languages"] == ["python"]
    assert payload["scanner_statuses"][0]["kind"] == "external"
    assert payload["readiness"]["state"] == "FIX BEFORE LAUNCH"
    assert payload["ai"]["status"] == "disabled"
