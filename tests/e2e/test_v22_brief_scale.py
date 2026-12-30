"""Scale and determinism gates for the v2.2 offline brief."""

from __future__ import annotations

import json
import runpy
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
GENERATOR = (
    REPO_ROOT
    / "tests"
    / "fixtures"
    / "integration_v21"
    / "scale"
    / "generate.py"
)


@pytest.fixture(scope="module")
def scale_project(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("v22-scale-base") / "scale"
    generator = runpy.run_path(str(GENERATOR))
    return generator["generate_scale_repo"](root)


def _without_timestamp(payload: dict) -> dict:
    normalized = dict(payload)
    normalized.pop("generated_at", None)
    return normalized


def test_500_file_brief_is_fast_bounded_and_deterministic(
    run_cli, scale_project: Path
) -> None:
    source_files = sum(
        1 for path in scale_project.rglob("*") if path.is_file()
    )
    assert source_files >= 500

    started = time.perf_counter()
    first = run_cli(
        "brief",
        scale_project,
        "--offline",
        "--mode",
        "interview",
        "--max-questions",
        "10",
        "--json",
        "-",
    )
    elapsed = time.perf_counter() - started

    assert first.returncode == 0, first.stderr
    assert elapsed < 15.0
    payload = json.loads(first.stdout)
    assert payload["schema_version"] == "2.2"
    assert payload["target"] == "scale"
    assert payload["mode"] == "interview"
    assert len(payload["flows"]) <= 8
    assert len(payload["reading_tour"]) <= 8
    assert len(payload["questions"]) <= 10
    mermaid_lines = len(payload["mermaid"].splitlines())
    assert 0 < mermaid_lines <= 200
    assert "/root/" not in first.stdout
    assert "/tmp/" not in first.stdout

    second = run_cli(
        "brief",
        scale_project,
        "--offline",
        "--mode",
        "interview",
        "--max-questions",
        "10",
        "--json",
        "-",
    )
    assert second.returncode == 0, second.stderr
    assert _without_timestamp(json.loads(second.stdout)) == _without_timestamp(
        payload
    )
