"""Tests for the npm audit runner."""

from __future__ import annotations

import json

from vibecheck.models import ScannerState
from vibecheck.runners.npm_audit import NpmAuditRunner, _parse_npm_audit_output

AUDIT_JSON = json.dumps(
    {
        "auditReportVersion": 2,
        "vulnerabilities": {
            "lodash": {
                "name": "lodash",
                "severity": "high",
                "isDirect": True,
                "via": [
                    {
                        "source": 1106913,
                        "name": "lodash",
                        "title": "Command Injection in lodash",
                        "url": "https://github.com/advisories/GHSA-35jh-r3h4-6jhm",
                        "severity": "high",
                        "range": "<4.17.21",
                    }
                ],
                "range": "<4.17.21",
                "fixAvailable": {"name": "lodash", "version": "4.17.21", "isSemVerMajor": False},
            }
        },
    }
)


def test_parser_reports_each_advisory_with_its_fix():
    findings = _parse_npm_audit_output("/project", AUDIT_JSON)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.tool == "npm-audit"
    assert finding.rule == "GHSA-35JH-R3H4-6JHM"
    assert finding.severity.value == "fix_now"
    assert "4.17.21" in finding.fix_prompt
    assert "lodash" in finding.title


def test_indirect_vulnerability_without_via_objects_still_reports():
    payload = json.dumps(
        {
            "vulnerabilities": {
                "minimist": {
                    "name": "minimist",
                    "severity": "critical",
                    "via": ["lodash"],
                    "range": "<1.2.6",
                    "fixAvailable": True,
                }
            }
        }
    )

    findings = _parse_npm_audit_output("/project", payload)

    assert len(findings) == 1
    assert findings[0].severity.value == "fix_now"
    assert "no fixed version" in findings[0].fix_prompt


def test_skipped_without_a_lockfile(tmp_path):
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")

    result = NpmAuditRunner().run_with_status(tmp_path)

    assert result.status is ScannerState.SKIPPED
    assert result.findings == ()


def test_empty_output_is_an_error_not_a_clean_result(tmp_path):
    import pytest

    with pytest.raises(ValueError):
        _parse_npm_audit_output(tmp_path, "")
