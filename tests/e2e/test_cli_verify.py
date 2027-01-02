"""Live anti-cheat verification integration tests (Task 37)."""

from __future__ import annotations

import pytest

import hashlib
import json
import shutil
import subprocess
from pathlib import Path

RAW_SECRET = "AKIA1234567890B3VC"


def _copy_tree(source: Path, destination: Path) -> None:
    for path in source.rglob("*"):
        if not path.is_file():
            continue
        target = destination / path.relative_to(source)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)


def _git(repo: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        check=True,
    )
    return completed.stdout


def _make_git_repo(tmp_path: Path, source: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _copy_tree(source, repo)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "vibecheck@example.test")
    _git(repo, "config", "user.name", "VibeCheck Test")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "baseline")
    return repo


def _git_state(repo: Path) -> tuple[str, str, str]:
    head = _git(repo, "rev-parse", "HEAD").strip()
    status = _git(repo, "status", "--porcelain")
    index = hashlib.sha256((repo / ".git" / "index").read_bytes()).hexdigest()
    return head, status, index


@pytest.mark.xfail(
    strict=True,
    reason=(
        "Open product decision: the classifier reports a relocated secret as a single "
        "CHEATED entry (see test_moved_secret_is_cheated_and_redacted), while this test "
        "asks for FIXED for the cleaned original location plus a separate CHEATED for the "
        "move. Change the contract deliberately or drop this expectation."
    ),
)
def test_git_base_verify_reports_fixed_and_cheated_without_touching_git(
    run_cli, integration_fixtures, tmp_path
):
    repo = _make_git_repo(tmp_path, integration_fixtures / "verify-before")
    _copy_tree(integration_fixtures / "verify-after", repo)
    before_state = _git_state(repo)

    git_bin = tmp_path / "git-bin"
    git_bin.mkdir()
    (git_bin / "git").symlink_to(shutil.which("git") or "git")
    path_env = {"PATH": str(git_bin)}

    output = tmp_path / "verify.json"
    html_path = tmp_path / "verify.html"
    result = run_cli(
        "verify",
        repo,
        "--git-base",
        "HEAD",
        "--offline",
        "--no-cache",
        "--fail-on",
        "none",
        "--json",
        output,
        "--out",
        html_path,
        env=path_env,
    )

    assert result.returncode == 1, result.stderr
    report = json.loads(output.read_text(encoding="utf-8"))
    statuses = {item["status"] for item in report["findings"]}
    assert {"FIXED", "CHEATED"} <= statuses
    assert report["scorecard"]["triggered"] is True
    assert report["scorecard"]["moved_secret_count"] >= 1

    html = html_path.read_text(encoding="utf-8")
    assert "FIXED" in html
    assert "CHEATED" in html
    assert RAW_SECRET not in output.read_text(encoding="utf-8")
    assert RAW_SECRET not in html

    assert _git_state(repo) == before_state


def test_v2_report_and_legacy_array_baselines_both_work(
    run_cli, integration_fixtures, tmp_path
):
    before = integration_fixtures / "verify-before"
    after = integration_fixtures / "verify-after"
    v2_baseline = tmp_path / "baseline-v2.json"

    scan = run_cli(
        "scan",
        before,
        "--offline",
        "--no-cache",
        "--fail-on",
        "none",
        "--json",
        v2_baseline,
    )
    assert scan.returncode == 0, scan.stderr

    legacy_baseline = tmp_path / "baseline-v1.json"
    legacy_baseline.write_text(
        json.dumps(
            [
                {
                    "tool": "vibecheck",
                    "rule": "hardcoded-secret",
                    "severity": "critical",
                    "confidence": "high",
                    "file": "app.py",
                    "line": 2,
                    "snippet": "password = AKIA************B3VC",
                }
            ]
        ),
        encoding="utf-8",
    )

    for baseline in (v2_baseline, legacy_baseline):
        output = tmp_path / f"verify-{baseline.stem}.json"
        result = run_cli(
            "verify",
            after,
            "--against",
            baseline,
            "--offline",
            "--no-cache",
            "--fail-on",
            "none",
            "--json",
            output,
        )
        assert result.returncode == 0, result.stderr
        report = json.loads(output.read_text(encoding="utf-8"))
        assert report["summary"]["fixed"] >= 1
        assert report["scorecard"]["triggered"] is False
