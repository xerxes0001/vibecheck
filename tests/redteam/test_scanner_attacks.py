"""Adversarial scanner-process, manifest, and git-boundary tests."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from vibecheck.checks.manifest_parsers import parse_manifests
from vibecheck.config import VibeCheckConfig, load_config
from vibecheck.engine import run_scan
from vibecheck.filesystem import build_file_index
from vibecheck.ignore import load_ignore_matcher
from vibecheck.models import ScannerState
from vibecheck.runners.base import run_tool
from vibecheck.verify import run_verify_command


def _token(*parts: str) -> str:
    return "".join(parts)


def test_malformed_non_utf8_scanner_output_fails_closed_without_leaking(
    redteam_fixtures: Path, tmp_path: Path
):
    child = redteam_fixtures / "hostile-scanners" / "emit_hostile.py"

    def parser(data: bytes, root: Path):
        _ = root
        return json.loads(data.decode("utf-8"))

    result = run_tool(
        [sys.executable, str(child), "malformed"],
        cwd=tmp_path,
        timeout=5.0,
        max_output_bytes=4096,
        deadline_monotonic=None,
        parser=parser,
    )

    assert result.status is ScannerState.FAILED
    assert result.findings == ()
    assert _token("AKIA", "1234567890", "B3VCAB") not in result.reason


def test_oversized_hostile_scanner_output_is_capped_and_redacted(
    redteam_fixtures: Path, tmp_path: Path
):
    child = redteam_fixtures / "hostile-scanners" / "emit_hostile.py"
    result = run_tool(
        [sys.executable, str(child), "oversized"],
        cwd=tmp_path,
        timeout=5.0,
        max_output_bytes=256,
        deadline_monotonic=None,
        parser=lambda data, root: [],
    )

    assert result.status is ScannerState.FAILED
    assert result.output_truncated is True
    assert _token("AKIA", "1234567890", "B3VCAB") not in result.reason
    assert len(result.reason) < 300


def test_malformed_manifests_and_yaml_tags_never_execute_or_crash(
    redteam_fixtures: Path, tmp_path: Path
):
    project = tmp_path / "project"
    shutil.copytree(redteam_fixtures / "hostile-manifests", project)
    marker = tmp_path / "yaml-executed"
    lock = project / "pnpm-lock.yaml"
    lock.write_text(
        lock.read_text(encoding="utf-8").replace(
            "/tmp/vibecheck-yaml-must-not-run", str(marker)
        ),
        encoding="utf-8",
    )

    config = VibeCheckConfig(offline=True, cache_enabled=False)
    report = run_scan(project, config=config, runners=())

    assert not marker.exists()
    assert report.schema_version == "2.0"
    assert any("could not parse package.json" in item for item in report.profile.warnings)
    assert any("could not parse pyproject.toml" in item for item in report.profile.warnings)


def test_deeply_nested_manifest_json_is_bounded_and_non_fatal(tmp_path: Path):
    payload = '{"dependencies":' + ("[" * 5_000) + ("]" * 5_000) + "}"
    (tmp_path / "package.json").write_text(payload, encoding="utf-8")
    config = load_config(tmp_path)
    matcher = load_ignore_matcher(tmp_path, config)
    index = build_file_index(tmp_path, config=config, matcher=matcher)

    assert parse_manifests(index) == ()


@pytest.mark.skipif(shutil.which("git") is None, reason="git is unavailable")
def test_hostile_git_attributes_and_filters_never_run_during_verify(
    redteam_fixtures: Path, tmp_path: Path
):
    repo = tmp_path / "repo"
    repo.mkdir()
    env = {
        **os.environ,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
    }

    def git(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", "-C", str(repo), *args],
            check=True,
            capture_output=True,
            text=True,
            env=env,
        )

    git("init", "-q")
    git("config", "user.email", "redteam@example.invalid")
    git("config", "user.name", "Red Team")
    shutil.copy2(
        redteam_fixtures / "hostile-git" / ".gitattributes",
        repo / ".gitattributes",
    )
    (repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    git("add", "-A")
    git("commit", "-qm", "baseline")

    marker = tmp_path / "filter-executed"
    quoted = shlex.quote(str(marker))
    git("config", "core.fsmonitor", f"touch {quoted}")
    git("config", "diff.external", f"touch {quoted}")
    git("config", "diff.evil.textconv", f"touch {quoted}")
    git("config", "filter.evil.clean", f"touch {quoted}")
    git("config", "filter.evil.process", f"touch {quoted}; cat")
    git("config", "filter.evil.required", "true")
    (repo / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
    index_before = (repo / ".git" / "index").stat().st_mtime_ns

    report = run_verify_command(
        repo,
        git_base="HEAD",
        config=VibeCheckConfig(offline=True, cache_enabled=False),
    )

    assert not marker.exists()
    assert (repo / ".git" / "index").stat().st_mtime_ns == index_before
    assert report.schema_version == "2.0"