"""False-positive benchmarks for clean projects and the VibeCheck repo itself."""

from __future__ import annotations

import json
from pathlib import Path

import pytest


@pytest.mark.parametrize("fixture_name", ["clean-python", "clean-js"])
def test_clean_fixture_scans_with_zero_fix_now_findings(
    run_cli, redteam_fixtures: Path, fixture_name: str
):
    project = redteam_fixtures / fixture_name

    result = run_cli(
        "scan",
        project,
        "--offline",
        "--fail-on",
        "none",
        "--json",
        "-",
    )

    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["summary"]["fix_now"] == 0
    assert report["summary"]["total"] == len(report["findings"])
    assert "finding(s):" not in result.stdout
    assert "finding(s):" in result.stderr


def test_vibecheck_repository_self_scan_has_zero_fix_now_findings(run_cli, repo_root: Path):
    result = run_cli(
        "scan",
        ".",
        "--offline",
        "--fail-on",
        "none",
        "--json",
        "-",
        cwd=repo_root,
        timeout=120,
    )

    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["summary"]["fix_now"] == 0
    assert report["profile"]["file_count"] > 0
    assert "finding(s):" in result.stderr