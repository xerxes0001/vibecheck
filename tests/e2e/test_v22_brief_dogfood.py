"""Release dogfood gates for the v2.2 brief, self-scan, and self-map."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = REPO_ROOT / "src" / "vibecheck" / "schemas" / "brief-2.2.schema.json"
MACHINE_PATH_MARKERS = ("/root/", "/home/", "/tmp/", "\\Users\\")
IGNORED_PARTS = {".git", "__pycache__", ".pytest_cache"}


def _source_snapshot(root: Path) -> dict[str, bytes]:
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
        and not any(part in IGNORED_PARTS for part in path.relative_to(root).parts)
    }


def _validate_brief_schema(payload: dict) -> None:
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(schema).validate(payload)


def test_v22_self_brief_is_schema_valid_grounded_and_read_only(
    run_cli,
) -> None:
    before = _source_snapshot(REPO_ROOT)
    result = run_cli(
        "brief",
        REPO_ROOT,
        "--offline",
        "--mode",
        "interview",
        "--max-questions",
        "12",
        "--json",
        "-",
        cwd=REPO_ROOT,
    )

    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    _validate_brief_schema(payload)

    assert payload["schema_version"] == "2.2"
    assert payload["target"] == "vibecheck"
    assert payload["mode"] == "interview"
    assert len(payload["flows"]) <= 8
    assert 5 <= len(payload["reading_tour"]) <= 8
    assert 1 <= len(payload["questions"]) <= 12
    assert len(payload["mermaid"].splitlines()) <= 200

    scorecards = {
        scorecard["lens"]: scorecard
        for scorecard in payload["posture"]["lens_scorecards"]
    }
    assert set(scorecards) == {
        "architecture",
        "boundaries",
        "ops",
        "reliability",
    }
    architecture = scorecards["architecture"]
    # A single minor finding (the god-module rule) stays visible in the scorecard and
    # in the report, but must not fail the release gate on its own: the gate is for
    # fix_now and fix_soon findings, which is what the score threshold guards.
    assert architecture["status"] in {"pass", "warn"}
    assert architecture["score"] >= 90
    assert architecture["fix_now"] == 0
    assert architecture["fix_soon"] == 0

    for marker in MACHINE_PATH_MARKERS:
        assert marker not in result.stdout
    assert _source_snapshot(REPO_ROOT) == before


def test_v22_dogfood_scan_and_self_map_meet_release_gates(
    run_cli, tmp_path: Path
) -> None:
    scan_path = tmp_path / "self-scan.json"
    map_path = tmp_path / "self-map.json"

    scan = run_cli(
        "scan",
        REPO_ROOT,
        "--offline",
        "--fail-on",
        "none",
        "--json",
        scan_path,
        cwd=REPO_ROOT,
    )
    assert scan.returncode == 0, scan.stderr
    report = json.loads(scan_path.read_text(encoding="utf-8"))
    assert report["schema_version"] == "2.0"
    assert report["summary"]["fix_now"] == 0
    assert report["summary"]["fix_soon"] == 0

    mapped = run_cli(
        "map",
        ".",
        "--offline",
        "--lens",
        "all",
        "--json",
        map_path,
        cwd=REPO_ROOT,
    )
    assert mapped.returncode == 0, mapped.stderr
    graph = json.loads(map_path.read_text(encoding="utf-8"))
    assert graph["schema_version"] == "2.1"
    assert graph["metrics"]["cycle_count"] == 0
    assert graph["metrics"]["cycles"] == []
    assert graph["metrics"]["orphan_node_ids"] == []

    scorecards = {
        scorecard["lens"]: scorecard
        for scorecard in graph["lens_scorecards"]
    }
    architecture = scorecards["architecture"]
    # A single minor finding (the god-module rule) stays visible in the scorecard and
    # in the report, but must not fail the release gate on its own: the gate is for
    # fix_now and fix_soon findings, which is what the score threshold guards.
    assert architecture["status"] in {"pass", "warn"}
    assert architecture["score"] >= 90
    assert architecture["fix_now"] == 0
    assert architecture["fix_soon"] == 0
