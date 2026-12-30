"""Scale, runtime, Mermaid, and MCP-budget gates for the v2.2 brief."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "fixtures" / "redteam" / "v22"),
)

from builders import generate_500_file_repo

from vibecheck.mcp_tools import call_tool

REPO_ROOT = Path(__file__).resolve().parents[2]
PREPTRACKER_POINTER = Path("/tmp/preptracker-path.txt")
_RUNTIME_BUDGET_SECONDS = 15.0
_MACHINE_MARKERS = ("/root/", "/home/", "/tmp/", "C:\\Users\\")


def _assert_no_machine_paths(text: str) -> None:
    for marker in _MACHINE_MARKERS:
        assert marker not in text, marker


def test_preptracker_brief_is_fast_and_mermaid_stays_bounded(run_cli) -> None:
    if not PREPTRACKER_POINTER.is_file():
        pytest.skip("PrepTracker fixture path is not present")
    target = Path(PREPTRACKER_POINTER.read_text(encoding="utf-8").strip())
    if not target.is_dir():
        pytest.skip("PrepTracker fixture directory is not present")

    started = time.perf_counter()
    result = run_cli(
        "brief",
        target,
        "--offline",
        "--no-cache",
        "--mode",
        "interview",
        "--max-questions",
        "10",
        "--json",
        "-",
        cwd=REPO_ROOT,
        timeout=60.0,
    )
    elapsed = time.perf_counter() - started

    assert result.returncode == 0, result.stderr
    assert elapsed < _RUNTIME_BUDGET_SECONDS, elapsed
    payload = json.loads(result.stdout)
    assert payload["schema_version"] == "2.2"
    assert payload["target"] == target.name
    mermaid_lines = len(payload["mermaid"].splitlines())
    assert 0 < mermaid_lines <= 200, mermaid_lines
    assert len(payload["flows"]) <= 8
    assert len(payload["reading_tour"]) <= 8
    assert len(payload["questions"]) <= 10
    _assert_no_machine_paths(result.stdout)
    _assert_no_machine_paths(result.stderr)


def test_synthetic_500_file_brief_and_mcp_budget(
    tmp_path: Path, run_cli
) -> None:
    target = generate_500_file_repo(tmp_path / "scale-500")
    indexed_files = sum(1 for path in target.rglob("*") if path.is_file())
    assert indexed_files >= 500

    started = time.perf_counter()
    result = run_cli(
        "brief",
        target,
        "--offline",
        "--no-cache",
        "--mode",
        "interview",
        "--max-questions",
        "12",
        "--json",
        "-",
        cwd=REPO_ROOT,
        timeout=60.0,
    )
    elapsed = time.perf_counter() - started

    assert result.returncode == 0, result.stderr
    assert elapsed < _RUNTIME_BUDGET_SECONDS, elapsed
    payload = json.loads(result.stdout)
    mermaid_lines = len(payload["mermaid"].splitlines())
    assert 0 < mermaid_lines <= 200, mermaid_lines
    assert payload["target"] == "scale-500"
    assert len(payload["flows"]) <= 8
    assert len(payload["reading_tour"]) <= 8
    assert len(payload["questions"]) <= 12
    _assert_no_machine_paths(result.stdout)

    envelope = call_tool(
        "vibecheck_brief",
        {
            "path": str(target),
            "mode": "interview",
            "offline": True,
            "max_questions": 12,
            "lens": "all",
        },
    )
    assert envelope["isError"] is False, envelope.get("content")
    text = envelope["content"][0]["text"]
    structured = envelope["structuredContent"]
    assert json.loads(text) == structured
    assert len(text) <= 32_000
    assert structured["schema_version"] == "2.2"
    assert structured["target"] == "scale-500"
    assert len(structured["mermaid"].splitlines()) <= 200
    _assert_no_machine_paths(text)
