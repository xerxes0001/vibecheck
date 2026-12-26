"""Tests for the external scanner runners."""

from __future__ import annotations

from pathlib import Path

from vibecheck.models import Confidence
from vibecheck.runners.base import run_tool
from vibecheck.runners.bandit import BanditRunner, bandit_runner
from vibecheck.runners.ruff import RuffRunner, ruff_runner

SAMPLE_APP = Path(__file__).resolve().parents[1] / "samples" / "insecure_app"
MISSING_BINARY = "vibecheck-binary-that-does-not-exist"


def test_ruff_runner_finds_findings_on_sample():
    findings = ruff_runner.run(SAMPLE_APP)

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
    assert ruff_runner.run(tmp_path) == []


def test_bandit_runner_finds_findings_on_sample():
    findings = bandit_runner.run(SAMPLE_APP)

    assert findings
    assert all(finding.tool == "bandit" for finding in findings)
    assert any(finding.rule == "B105" for finding in findings)
    assert any(finding.rule == "B608" for finding in findings)
    assert all(finding.file and finding.file.endswith("app.py") for finding in findings)
    assert all(finding.line is not None for finding in findings)


def test_bandit_runner_returns_empty_list_on_empty_dir(tmp_path):
    assert bandit_runner.run(tmp_path) == []


def test_missing_binary_returns_missing_status_without_raising():
    result = run_tool([MISSING_BINARY, "check"], lambda stdout: [])

    assert result.status == "missing"
    assert result.findings == []

    ruff = RuffRunner(binary=MISSING_BINARY)
    ruff_result = ruff.run_with_status(SAMPLE_APP)
    assert ruff_result.status == "missing"
    assert ruff_result.findings == []
    assert ruff.run(SAMPLE_APP) == []

    bandit = BanditRunner(binary=MISSING_BINARY)
    bandit_result = bandit.run_with_status(SAMPLE_APP)
    assert bandit_result.status == "missing"
    assert bandit_result.findings == []
    assert bandit.run(SAMPLE_APP) == []
