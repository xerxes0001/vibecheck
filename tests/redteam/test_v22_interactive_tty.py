"""Non-TTY and machine-output guards for the v2.2 interactive drill."""

from __future__ import annotations

import sys
from pathlib import Path

import click
import pytest

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "fixtures" / "redteam" / "v22"),
)

from builders import hostile_repo

from vibecheck._cli_brief_support import _validate_flag_combinations


def _snapshot(root: Path) -> dict[str, bytes]:
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def test_non_tty_interactive_exits_two_without_prompt_or_writes(
    tmp_path: Path, run_cli
) -> None:
    target = hostile_repo(tmp_path / "interactive-target")
    before = _snapshot(target)

    result = run_cli(
        "brief",
        target,
        "--offline",
        "--interactive",
    )

    assert result.returncode == 2
    assert "interactive terminal" in result.stderr
    assert "Your answer" not in result.stdout
    assert "Session scorecard" not in result.stdout
    assert "ignored" not in result.stdout.lower()
    assert _snapshot(target) == before


def test_tty_interactive_rejects_machine_stdout_payloads() -> None:
    base = {
        "out_path": None,
        "html_output": False,
        "markdown_path": None,
        "json_path": None,
        "ai": False,
        "ai_dry_run": False,
        "offline": True,
        "interactive": True,
        "max_questions": 12,
        "ai_max_files": 8,
        "is_tty": True,
    }

    with pytest.raises(click.UsageError, match="--json -"):
        _validate_flag_combinations(**{**base, "json_path": "-"})
    with pytest.raises(click.UsageError, match="--markdown -"):
        _validate_flag_combinations(**{**base, "markdown_path": "-"})


def test_offline_ai_is_rejected_before_any_provider_call(
    tmp_path: Path, run_cli
) -> None:
    target = hostile_repo(tmp_path / "offline-ai-target")
    before = _snapshot(target)

    result = run_cli(
        "brief",
        target,
        "--offline",
        "--ai",
    )

    assert result.returncode == 2
    assert "--ai-dry-run" in result.stderr
    assert "Brief:" not in result.stdout
    assert _snapshot(target) == before
