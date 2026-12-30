"""End-to-end integration tests for the v2.2 ``vibecheck brief`` CLI."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURE = REPO_ROOT / "tests" / "fixtures" / "integration_v22" / "surface_app"
SCHEMA_PATH = REPO_ROOT / "src" / "vibecheck" / "schemas" / "brief-2.2.schema.json"
RAW_SECRET = "AKIA1234567890B3VC"
MACHINE_PATH_MARKERS = ("/root/", "/home/", "/tmp/", "\\Users\\")


def _validate_brief_schema(payload: dict) -> None:
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(schema).validate(payload)


def _assert_no_machine_path(text: str) -> None:
    for marker in MACHINE_PATH_MARKERS:
        assert marker not in text, marker


def test_brief_interview_markdown_stdout(run_cli) -> None:
    result = run_cli(
        "brief",
        FIXTURE,
        "--offline",
        "--mode",
        "interview",
        "--max-questions",
        "6",
        "--markdown",
        "-",
    )

    assert result.returncode == 0, result.stderr
    assert result.stdout.startswith("# VibeCheck Brief")
    assert "schema 2.2 · mode interview" in result.stdout
    assert "## Interview questions" in result.stdout
    assert result.stdout.count("<details>") == 6
    assert result.stdout.count("</details>") == 6
    assert RAW_SECRET not in result.stdout
    _assert_no_machine_path(result.stdout)
    assert "Brief: surface_app (interview)" in result.stderr
    assert "Brief:" not in result.stdout


def test_brief_json_stdout_is_schema_valid_and_grounded(
    run_cli, tree_snapshot
) -> None:
    before = tree_snapshot(FIXTURE)
    result = run_cli(
        "brief",
        FIXTURE,
        "--offline",
        "--mode",
        "interview",
        "--max-questions",
        "10",
        "--json",
        "-",
    )

    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    _validate_brief_schema(payload)

    assert payload["schema_version"] == "2.2"
    assert payload["target"] == "surface_app"
    assert payload["mode"] == "interview"
    assert set(payload["posture"]) == {
        "deploy_readiness",
        "lens_scorecards",
        "strengths",
        "gaps",
        "next_steps",
    }
    assert len(payload["posture"]["lens_scorecards"]) == 4
    assert 1 <= len(payload["flows"]) <= 8
    assert payload["flows"][0]["method"] == "GET"
    assert payload["flows"][0]["path"] == "/api/status"
    assert payload["flows"][0]["auth_status"] == "unguarded"
    assert "STATUS_ENDPOINT: read in 1 file(s)" in payload["overview"][
        "env_contract_summary"
    ]
    assert payload["overview"]["env_contract_summary"]
    assert 1 <= len(payload["questions"]) <= 10
    assert all(
        question["grounded_files"] or question["grounded_routes"]
        for question in payload["questions"]
    )
    assert all(
        question["source"] == "deterministic" for question in payload["questions"]
    )
    assert len(payload["mermaid"].splitlines()) <= 200
    assert RAW_SECRET not in result.stdout
    assert "1234567890" not in result.stdout
    _assert_no_machine_path(result.stdout)
    assert tree_snapshot(FIXTURE) == before


def test_brief_html_output_is_self_contained_and_read_only(
    run_cli, tmp_path: Path, tree_snapshot
) -> None:
    html_path = tmp_path / "surface-brief.html"
    before = tree_snapshot(FIXTURE)
    result = run_cli("brief", FIXTURE, "--offline", "--out", html_path)

    assert result.returncode == 0, result.stderr
    html = html_path.read_text(encoding="utf-8")
    assert html.lstrip().startswith("<!DOCTYPE html>")
    assert 'id="vc-brief-root"' in html
    assert 'data-schema="2.2"' in html
    assert html.count("default-src 'none'") == 1
    assert "connect-src 'none'" in html
    assert "<link" not in html
    assert "<script src" not in html
    for tab in (
        "vc-tab-overview",
        "vc-tab-tour",
        "vc-tab-flashcards",
        "vc-tab-posture",
    ):
        assert f'id="{tab}"' in html
    match = re.search(
        r'<script type="application/json" id="vc-brief-data">(.*?)</script>',
        html,
        flags=re.DOTALL,
    )
    assert match is not None
    embedded = json.loads(match.group(1))
    assert embedded["schema_version"] == "2.2"
    assert embedded["target"] == "surface_app"
    assert RAW_SECRET not in html
    _assert_no_machine_path(html)
    assert tree_snapshot(FIXTURE) == before


def test_brief_temp_html_is_written_outside_the_target(
    run_cli, tree_snapshot
) -> None:
    before = tree_snapshot(FIXTURE)
    result = run_cli("brief", FIXTURE, "--offline", "--html")

    assert result.returncode == 0, result.stderr
    match = re.search(r"HTML brief: (\S+)", result.stdout)
    assert match is not None
    generated = Path(match.group(1))
    try:
        assert generated.is_file()
        assert not generated.resolve().is_relative_to(FIXTURE.resolve())
        assert 'id="vc-brief-root"' in generated.read_text(encoding="utf-8")
        assert tree_snapshot(FIXTURE) == before
    finally:
        generated.unlink(missing_ok=True)


def test_brief_ai_dry_run_and_lens_subset_are_wired(run_cli) -> None:
    result = run_cli(
        "brief",
        FIXTURE,
        "--offline",
        "--ai-dry-run",
        "--lens",
        "ops",
        "--json",
        "-",
    )

    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    status = payload["ai_status"]
    assert status["requested"] is True
    assert status["dry_run"] is True
    assert status["state"] == "skipped"
    assert 1 <= status["files_considered"] <= 8
    assert status["token_estimate"] > 0
    scorecards = payload["posture"]["lens_scorecards"]
    assert [scorecard["lens"] for scorecard in scorecards] == ["ops"]
    assert "AI: skipped" in result.stderr


def test_brief_interactive_and_output_guards_are_enforced(run_cli) -> None:
    interactive = run_cli(
        "brief", FIXTURE, "--offline", "--interactive"
    )
    assert interactive.returncode == 2
    assert "interactive terminal" in interactive.stderr

    offline_ai = run_cli(
        "brief", FIXTURE, "--offline", "--ai"
    )
    assert offline_ai.returncode == 2
    assert "--ai-dry-run" in offline_ai.stderr

    two_stdout = run_cli(
        "brief",
        FIXTURE,
        "--offline",
        "--json",
        "-",
        "--markdown",
        "-",
    )
    assert two_stdout.returncode == 2
    assert "only one of --json or --markdown" in two_stdout.stderr
