"""Tests for the pip-audit runner."""

from __future__ import annotations

import json

from vibecheck.models import ScannerState
from vibecheck.runners.pip_audit import PipAuditRunner, _parse_pip_audit_output

ADVISORY_JSON = json.dumps(
    {
        "dependencies": [
            {
                "name": "requests",
                "version": "2.19.0",
                "vulns": [
                    {
                        "id": "PYSEC-2023-74",
                        "fix_versions": ["2.31.0"],
                        "description": "Unintended leak of Proxy-Authorization header.",
                    }
                ],
            },
            {"name": "click", "version": "8.1.7", "vulns": []},
        ],
        "fixes": [],
    }
)


def test_parses_advisory_into_finding(tmp_path):
    findings = _parse_pip_audit_output(tmp_path, ADVISORY_JSON)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.tool == "pip-audit"
    assert finding.rule == "PYSEC-2023-74"
    assert "requests 2.19.0" in finding.title
    assert "2.31.0" in finding.fix_prompt
    assert finding.file == "requirements.txt"


def test_accepts_bare_list_output(tmp_path):
    payload = json.dumps(
        [
            {
                "name": "urllib3",
                "version": "1.26.0",
                "vulns": [{"id": "PYSEC-2021-1", "fix_versions": [], "description": ""}],
            }
        ]
    )

    findings = _parse_pip_audit_output(tmp_path, payload)

    assert len(findings) == 1
    assert "no fixed version" in findings[0].fix_prompt


def test_clean_project_reports_nothing(tmp_path):
    payload = json.dumps({"dependencies": [{"name": "click", "version": "8.1.7", "vulns": []}]})

    assert _parse_pip_audit_output(tmp_path, payload) == []


def test_skipped_without_requirements_file(tmp_path):
    result = PipAuditRunner().run_with_status(tmp_path)

    assert result.status is ScannerState.SKIPPED
    assert result.findings == ()


def test_missing_binary_returns_missing_status(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n", encoding="utf-8")

    result = PipAuditRunner(binary="vibecheck-pip-audit-that-does-not-exist").run_with_status(tmp_path)

    assert result.status is ScannerState.MISSING
    assert result.findings == ()


def test_empty_output_is_not_a_clean_result(tmp_path):
    import pytest

    with pytest.raises(ValueError):
        _parse_pip_audit_output(tmp_path, "")
