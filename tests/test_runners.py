"""Tests for the external scanner runners."""

from __future__ import annotations

from pathlib import Path

import pytest

from vibecheck.models import Confidence, ScannerState
from vibecheck.runners.bandit import BanditRunner, bandit_runner
from vibecheck.runners.base import run_tool
from vibecheck.runners.ruff import RuffRunner, ruff_runner

SAMPLE_APP = Path(__file__).resolve().parents[1] / "samples" / "insecure_app"
MISSING_BINARY = "vibecheck-binary-that-does-not-exist"


def test_ruff_runner_finds_findings_on_sample():
    from vibecheck.runners.base import resolve_binary

    if resolve_binary("ruff") is None:
        pytest.skip("ruff binary is not installed")
    result = ruff_runner.run_with_status(SAMPLE_APP)
    assert result.status is ScannerState.RAN
    findings = result.findings

    assert findings
    assert all(finding.tool == "ruff" for finding in findings)
    assert all(finding.confidence is Confidence.HIGH for finding in findings)
    assert any(finding.file and finding.file.endswith("app.py") for finding in findings)
    assert all(finding.line is not None for finding in findings)
    # E722 (bare except) is reported by ruff with default rules on the sample.
    assert any(finding.rule == "E722" for finding in findings)
    assert all(finding.snippet == "" for finding in findings)
    assert all(finding.plain_explanation for finding in findings)


def test_ruff_runner_returns_empty_list_on_empty_dir(tmp_path):
    result = ruff_runner.run_with_status(tmp_path)

    assert result.status is ScannerState.RAN
    assert result.findings == ()


def test_bandit_runner_finds_findings_on_sample():
    from vibecheck.runners.base import resolve_binary

    if resolve_binary("bandit") is None:
        pytest.skip("bandit binary is not installed")
    result = bandit_runner.run_with_status(SAMPLE_APP)
    assert result.status is ScannerState.RAN
    findings = result.findings

    assert findings
    assert all(finding.tool == "bandit" for finding in findings)
    assert any(finding.rule == "B105" for finding in findings)
    assert any(finding.rule == "B608" for finding in findings)
    assert all(finding.file and finding.file.endswith("app.py") for finding in findings)
    assert all(finding.line is not None for finding in findings)


def test_bandit_runner_returns_empty_list_on_empty_dir(tmp_path):
    from vibecheck.runners.base import resolve_binary

    if resolve_binary("bandit") is None:
        pytest.skip("bandit binary is not installed")
    result = bandit_runner.run_with_status(tmp_path)

    assert result.status is ScannerState.RAN
    assert result.findings == ()


def test_missing_binary_returns_missing_status_without_raising():
    result = run_tool(
        [MISSING_BINARY, "check"],
        cwd=SAMPLE_APP,
        timeout=5.0,
        max_output_bytes=1024,
        deadline_monotonic=None,
    )

    assert result.status is ScannerState.MISSING
    assert result.findings == ()

    ruff = RuffRunner(binary=MISSING_BINARY)
    ruff_result = ruff.run_with_status(SAMPLE_APP)
    assert ruff_result.status is ScannerState.MISSING
    assert ruff_result.findings == ()

    bandit = BanditRunner(binary=MISSING_BINARY)
    bandit_result = bandit.run_with_status(SAMPLE_APP)
    assert bandit_result.status is ScannerState.MISSING
    assert bandit_result.findings == ()


def test_ruff_isolated_from_target_config(tmp_path):
    (tmp_path / "app.py").write_text("import os\n", encoding="utf-8")
    (tmp_path / "ruff.toml").write_text('exclude = ["app.py"]\n', encoding="utf-8")

    result = ruff_runner.run_with_status(tmp_path)

    assert result.status is ScannerState.RAN
    assert any(finding.rule == "F401" for finding in result.findings)


def test_ruff_scans_only_snapshot_files(tmp_path):
    (tmp_path / ".vibecheckignore").write_text("ignored.py\n", encoding="utf-8")
    (tmp_path / "ignored.py").write_text("import os\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")

    result = ruff_runner.run_with_status(tmp_path)

    assert all(finding.file != "ignored.py" for finding in result.findings)


def test_bandit_isolated_from_target_config(tmp_path):
    from vibecheck.runners.base import resolve_binary

    if resolve_binary("bandit") is None:
        pytest.skip("bandit binary is not installed")
    (tmp_path / "app.py").write_text(
        "import subprocess\nsubprocess.call('ls', shell=True)\n", encoding="utf-8"
    )
    (tmp_path / "pyproject.toml").write_text(
        '[tool.bandit]\nexclude_dirs = ["app.py"]\n', encoding="utf-8"
    )

    result = bandit_runner.run_with_status(tmp_path)

    assert result.status is ScannerState.RAN
    assert any(finding.rule.startswith("B60") for finding in result.findings)


def test_ruff_parser_rejects_a_path_outside_the_target():
    import json

    from vibecheck.runners.ruff import _parse_ruff_output

    payload = json.dumps(
        [
            {
                "code": "F401",
                "message": "unused import",
                "filename": "/elsewhere/app.py",
                "location": {"row": 1},
            }
        ]
    )

    with pytest.raises(ValueError):
        _parse_ruff_output("/project", payload)


def test_bandit_parser_rejects_a_path_outside_the_target():
    import json

    from vibecheck.runners.bandit import _parse_bandit_output

    payload = json.dumps(
        {
            "results": [
                {
                    "test_id": "B105",
                    "issue_text": "hardcoded password",
                    "filename": "/etc/passwd",
                    "line_number": 1,
                    "issue_severity": "HIGH",
                    "issue_confidence": "HIGH",
                }
            ]
        }
    )

    with pytest.raises(ValueError):
        _parse_bandit_output("/project", payload)
