"""Round-trip and v1 compatibility tests for the report schema."""

from __future__ import annotations

import json
from pathlib import Path

from vibecheck.models import (
    Confidence,
    FindingCategory,
    Severity,
    VerifyFinding,
    VerifyStatus,
    VerifySummary,
    coerce_legacy_finding,
    model_to_dict,
    scan_report_from_dict,
    verify_report_from_dict,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "core"


def load(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def test_scan_report_fixture_round_trips_exactly():
    fixture = load("scan-report.v2.json")
    report = scan_report_from_dict(fixture)

    assert model_to_dict(report) == fixture


def test_scan_report_fixture_has_generated_at_and_readiness():
    report = scan_report_from_dict(load("scan-report.v2.json"))

    assert report.generated_at == "2026-12-26T00:00:00Z"
    assert report.readiness.critical_secret_count == 1
    assert report.summary.fix_now == 1
    assert report.findings[0].canonical_rule_id == "vibecheck.secrets.hardcoded"


def test_legacy_array_coerces_to_findings_and_new_severities():
    findings = [coerce_legacy_finding(item) for item in load("legacy-findings.json")]

    assert [finding.severity for finding in findings] == [
        Severity.FIX_NOW,
        Severity.FIX_SOON,
        Severity.MINOR,
        Severity.FIX_NOW,
        Severity.MINOR,
    ]
    assert all(finding.id.startswith("vc_") for finding in findings)
    assert all(len(finding.fingerprint) == 64 for finding in findings)
    assert all(finding.canonical_rule_id for finding in findings)


def test_legacy_finding_retains_tool_rule_and_derives_identity():
    legacy = load("legacy-findings.json")[0]
    finding = coerce_legacy_finding(legacy)

    assert finding.tool == "vibecheck"
    assert finding.rule == "hardcoded-secret"
    assert finding.severity is Severity.FIX_NOW
    assert finding.confidence is Confidence.HIGH
    assert finding.category is FindingCategory.QUALITY or finding.category is not None


def test_legacy_array_accepts_new_severity_spellings():
    finding = coerce_legacy_finding(
        {
            "tool": "vibecheck",
            "rule": "hardcoded-secret",
            "severity": "fix_soon",
            "confidence": "low",
            "file": "app.py",
            "line": 1,
        }
    )

    assert finding.severity is Severity.FIX_SOON
    assert finding.confidence is Confidence.LOW


def test_verify_report_round_trips():
    payload = {
        "schema_version": "2.0",
        "generated_at": "2026-12-26T00:00:00Z",
        "target": ".",
        "baseline_source": "prev.json",
        "git_base": "HEAD~1",
        "findings": [
            {
                "finding": {
                    "id": "vc_0123456789abcdef",
                    "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    "tool": "vibecheck",
                    "rule": "hardcoded-secret",
                    "canonical_rule_id": "vibecheck.secrets.hardcoded",
                    "title": "Hardcoded secret",
                    "severity": "fix_now",
                    "confidence": "high",
                    "category": "secrets",
                    "file": "config.py",
                    "line": 3,
                    "end_line": None,
                    "snippet": "API_KEY = \"AKIA************B3VC\"",
                    "symbol": None,
                    "plain_explanation": "A credential is written in the code.",
                    "what_could_happen": "Anyone can use the key.",
                    "fix_prompt": "Use an environment variable.",
                },
                "status": "FIXED",
                "reasons": ["the flagged line was removed"],
                "evidence": [],
                "previous_fingerprint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            }
        ],
        "scorecard": {
            "triggered": False,
            "suppression_count": 0,
            "swallowed_exception_count": 0,
            "test_sabotage_count": 0,
            "moved_secret_count": 0,
            "summary": "",
        },
        "summary": {
            "total": 1,
            "fixed": 1,
            "still_open": 0,
            "new": 0,
            "cheated": 0,
        },
        "scanner_statuses": [],
    }
    report = verify_report_from_dict(payload)

    assert isinstance(report.findings[0], VerifyFinding)
    assert report.findings[0].status is VerifyStatus.FIXED
    assert isinstance(report.summary, VerifySummary)
    assert model_to_dict(report) == payload
