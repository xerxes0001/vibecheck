"""Tests for the canonical, key-stable JSON report serializers."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import pytest

from vibecheck.models import (
    DeployState,
    ScanReport,
    VerifyReport,
    scan_report_from_dict,
    verify_report_from_dict,
)
from vibecheck.report import report_to_json, verify_to_json

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "report"

FINDING_FIELDS = [
    "id",
    "fingerprint",
    "tool",
    "rule",
    "canonical_rule_id",
    "title",
    "severity",
    "confidence",
    "category",
    "file",
    "line",
    "end_line",
    "snippet",
    "symbol",
    "plain_explanation",
    "what_could_happen",
    "fix_prompt",
]
SCAN_FIELDS = [
    "schema_version",
    "generated_at",
    "target",
    "profile",
    "findings",
    "scanner_statuses",
    "readiness",
    "summary",
    "ai",
]
VERIFY_FIELDS = [
    "schema_version",
    "generated_at",
    "target",
    "baseline_source",
    "git_base",
    "findings",
    "scorecard",
    "summary",
    "scanner_statuses",
]


def load_scan() -> ScanReport:
    payload = json.loads((FIXTURES / "scan-report.json").read_text(encoding="utf-8"))
    return scan_report_from_dict(payload)


def load_verify() -> VerifyReport:
    payload = json.loads((FIXTURES / "verify-report.json").read_text(encoding="utf-8"))
    return verify_report_from_dict(payload)


def test_json_export_contains_every_field():
    payload = json.loads(report_to_json(load_scan()))

    assert payload["schema_version"] == "2.0"
    assert list(payload) == SCAN_FIELDS
    assert payload["findings"][0]["severity"] == "fix_now"
    assert payload["findings"][0]["fix_prompt"].startswith("In config.py")
    assert list(payload["findings"][0]) == FINDING_FIELDS
    assert set(payload["scanner_statuses"][0]) == {
        "name",
        "kind",
        "status",
        "reason",
        "duration_ms",
        "findings_count",
        "fallback_for",
        "version",
        "output_truncated",
    }
    assert set(payload["readiness"]) == {
        "state",
        "label",
        "reasons",
        "fix_now_count",
        "fix_soon_count",
        "critical_secret_count",
        "incomplete",
    }
    assert set(payload["summary"]) == {
        "total",
        "fix_now",
        "fix_soon",
        "minor",
        "high_confidence",
        "scanners_ran",
        "scanners_missing",
        "scanners_failed",
        "scanners_skipped",
        "scanners_timed_out",
        "incomplete",
    }
    assert set(payload["ai"]) == {
        "requested",
        "dry_run",
        "status",
        "provider",
        "model",
        "files_considered",
        "token_estimate",
        "reason",
    }
    assert set(payload["profile"]) == {
        "root",
        "languages",
        "frameworks",
        "package_files",
        "is_git_repo",
        "file_count",
        "ignored_count",
        "total_bytes",
        "warnings",
    }


def test_scan_json_is_valid_key_stable_and_schema_versioned():
    report = load_scan()

    first = report_to_json(report)
    second = report_to_json(report)

    assert first == second
    assert first.endswith("\n")
    payload = json.loads(first)
    assert payload["schema_version"] == "2.0"
    assert payload["readiness"]["state"] == "FIX BEFORE LAUNCH"
    assert payload["findings"][0]["severity"] == "fix_now"

    critical = dataclasses.replace(
        report,
        readiness=dataclasses.replace(
            report.readiness,
            state=DeployState.DO_NOT_DEPLOY,
            label=DeployState.DO_NOT_DEPLOY.value,
        ),
    )
    assert "DO NOT DEPLOY — CRITICAL LEAKS" in report_to_json(critical)


def test_verify_json_uses_the_verify_schema():
    payload = json.loads(verify_to_json(load_verify()))

    assert payload["schema_version"] == "2.0"
    assert list(payload) == VERIFY_FIELDS
    entry = payload["findings"][0]
    assert list(entry) == [
        "finding",
        "status",
        "reasons",
        "evidence",
        "previous_fingerprint",
    ]
    assert entry["status"] == "FIXED"
    assert entry["finding"]["severity"] == "fix_now"
    assert list(entry["finding"]) == FINDING_FIELDS
    cheated = payload["findings"][3]
    assert cheated["status"] == "CHEATED"
    assert cheated["evidence"][0]["kind"] == "suppression"
    assert set(payload["scorecard"]) == {
        "triggered",
        "suppression_count",
        "swallowed_exception_count",
        "test_sabotage_count",
        "moved_secret_count",
        "summary",
    }
    assert set(payload["summary"]) == {
        "total",
        "fixed",
        "still_open",
        "new",
        "cheated",
    }


def test_report_to_json_handles_both_report_kinds():
    verify = load_verify()

    assert report_to_json(verify) == verify_to_json(verify)
    assert json.loads(report_to_json(load_scan()))["schema_version"] == "2.0"


def test_json_never_includes_raw_scanner_paths_or_secrets():
    scan = load_scan()
    text = report_to_json(scan)
    payload = json.loads(text)

    assert "AKIA************B3VC" in text
    assert "/root/" not in text
    assert "C:\\\\" not in text
    for finding in payload["findings"]:
        assert finding["file"] is None or not finding["file"].startswith("/")
    for status in payload["scanner_statuses"]:
        assert "/" not in status["name"]


def test_json_serializers_reject_unexpected_objects():
    with pytest.raises(TypeError):
        report_to_json(object())
    with pytest.raises(TypeError):
        verify_to_json(load_scan())
