"""Mocked AI integration path tests (Task 39)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

from vibecheck.ai.settings import API_KEY_ENV, BASE_URL_ENV, MODEL_ENV

RAW_SECRET = "AKIA1234567890B3VC"
FAKE_API_KEY = "sk-test-not-a-real-key"


def _load_fake_server(repo_root: Path):
    path = repo_root / "tests" / "fixtures" / "integration" / "ai-server.py"
    spec = importlib.util.spec_from_file_location("vibecheck_fake_ai_server", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _candidate() -> dict:
    return {
        "slug": "missing-auth-check",
        "category": "auth",
        "title": "The handler does not check who is calling it",
        "severity": "fix_now",
        "confidence": "high",
        "file": "app.py",
        "line": 4,
        "end_line": 4,
        "snippet": "def handler():",
        "explanation": "The handler can be invoked by any caller.",
        "impact": "Anybody can trigger the handler.",
        "fix_prompt": "Add an authorization check before doing the work.",
    }


def _ai_env(server) -> dict[str, str]:
    return {
        BASE_URL_ENV: server.base_url,
        API_KEY_ENV: FAKE_API_KEY,
        MODEL_ENV: "fake-model",
    }


def _static_findings(report: dict) -> set[tuple[object, ...]]:
    return {
        (
            item["canonical_rule_id"],
            item["file"],
            item["line"],
            item["fingerprint"],
        )
        for item in report["findings"]
        if item["tool"] != "ai"
    }


def test_ai_review_sends_redacted_request_and_merges_a_localized_finding(
    run_cli, integration_fixtures, repo_root, tmp_path
):
    project = integration_fixtures / "ai-project"
    fake_server = _load_fake_server(repo_root)
    out = tmp_path / "scan-ai.json"
    baseline_path = tmp_path / "scan-static.json"

    baseline = run_cli(
        "scan",
        project,
        "--offline",
        "--no-cache",
        "--fail-on",
        "none",
        "--json",
        baseline_path,
    )
    assert baseline.returncode == 0, baseline.stderr

    with fake_server.FakeAIServer(candidates=[_candidate()]) as server:
        result = run_cli(
            "scan",
            project,
            "--no-cache",
            "--fail-on",
            "none",
            "--ai",
            "--json",
            out,
            env=_ai_env(server),
        )

        assert result.returncode == 0, result.stderr
        assert server.request_count == 1
        assert server.paths == ["/chat/completions"]
        assert server.last_body
        assert RAW_SECRET not in server.last_body
        assert FAKE_API_KEY not in server.last_body
        assert server.headers[0].get("Authorization") == f"Bearer {FAKE_API_KEY}"

    report = json.loads(out.read_text(encoding="utf-8"))
    static_report = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert report["ai"]["status"] == "completed"
    assert report["ai"]["files_considered"] >= 1
    assert report["ai"]["token_estimate"] > 0
    assert _static_findings(report) == _static_findings(static_report)

    ai_findings = [item for item in report["findings"] if item["tool"] == "ai"]
    assert len(ai_findings) == 1
    assert ai_findings[0]["canonical_rule_id"].startswith("vibecheck.ai.")
    assert ai_findings[0]["file"] == "app.py"
    assert ai_findings[0]["line"] == 4
    assert RAW_SECRET not in out.read_text(encoding="utf-8")


def test_ai_server_failure_falls_back_to_the_static_report(
    run_cli, integration_fixtures, repo_root, tmp_path
):
    project = integration_fixtures / "ai-project"
    fake_server = _load_fake_server(repo_root)
    out = tmp_path / "scan-ai-error.json"

    with fake_server.FakeAIServer(mode="error") as server:
        result = run_cli(
            "scan",
            project,
            "--no-cache",
            "--fail-on",
            "none",
            "--ai",
            "--json",
            out,
            env=_ai_env(server),
        )
        assert server.request_count == 1

    assert result.returncode == 0, result.stderr
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["ai"]["status"] == "failed"
    assert not [item for item in report["findings"] if item["tool"] == "ai"]
    assert [item for item in report["findings"] if item["tool"] != "ai"]
    assert FAKE_API_KEY not in out.read_text(encoding="utf-8")
    assert "500" in report["ai"]["reason"]


def test_ai_dry_run_makes_zero_requests(run_cli, integration_fixtures, repo_root, tmp_path):
    project = integration_fixtures / "ai-project"
    fake_server = _load_fake_server(repo_root)
    out = tmp_path / "scan-ai-dry.json"

    with fake_server.FakeAIServer(candidates=[_candidate()]) as server:
        result = run_cli(
            "scan",
            project,
            "--offline",
            "--no-cache",
            "--ai-dry-run",
            "--fail-on",
            "none",
            "--json",
            out,
            env=_ai_env(server),
        )
        assert server.request_count == 0

    assert result.returncode == 0, result.stderr
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["ai"]["dry_run"] is True
    assert "AI dry run" in report["ai"]["reason"]
    assert "AI dry run" in result.stdout


def test_ai_and_offline_conflict_before_any_connection(
    run_cli, integration_fixtures, repo_root, tmp_path
):
    project = integration_fixtures / "ai-project"
    fake_server = _load_fake_server(repo_root)

    with fake_server.FakeAIServer(candidates=[_candidate()]) as server:
        result = run_cli(
            "scan",
            project,
            "--offline",
            "--ai",
            "--fail-on",
            "none",
            env=_ai_env(server),
        )
        assert server.request_count == 0

    assert result.returncode == 2
    assert "offline" in result.stderr.lower()
