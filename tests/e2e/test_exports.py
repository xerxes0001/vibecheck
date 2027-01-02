"""Cross-surface report integration tests (Task 36)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from vibecheck.masking import mask_secret

RAW_SECRET = "AKIA1234567890B3VC"
MASKED_SECRET = mask_secret(RAW_SECRET)


def _write_scan_outputs(run_cli, project: Path, out: Path):
    result = run_cli(
        "scan",
        project,
        "--offline",
        "--no-cache",
        "--fail-on",
        "none",
        "--json",
        out / "scan.json",
        "--sarif",
        out / "scan.sarif",
        "--prompt-bundle",
        out / "prompt.md",
        "--out",
        out / "scan.html",
    )
    assert result.returncode == 0, result.stderr
    return {
        "json": json.loads((out / "scan.json").read_text(encoding="utf-8")),
        "sarif": json.loads((out / "scan.sarif").read_text(encoding="utf-8")),
        "prompt": (out / "prompt.md").read_text(encoding="utf-8"),
        "html": (out / "scan.html").read_text(encoding="utf-8"),
        "json_text": (out / "scan.json").read_text(encoding="utf-8"),
        "sarif_text": (out / "scan.sarif").read_text(encoding="utf-8"),
    }


def _validate_scan_schema(repo_root: Path, report: dict) -> None:
    jsonschema = pytest.importorskip("jsonschema")
    schema_path = repo_root / "src" / "vibecheck" / "schemas" / "scan-report.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(schema).validate(report)


def _validate_verify_schema(repo_root: Path, report: dict) -> None:
    jsonschema = pytest.importorskip("jsonschema")
    schema_path = repo_root / "src" / "vibecheck" / "schemas" / "verify-report.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(schema).validate(report)


def test_all_surfaces_agree_on_findings_ids_and_redaction(
    run_cli, integration_fixtures, repo_root, tmp_path
):
    project = integration_fixtures / "mixed-project"
    surfaces = _write_scan_outputs(run_cli, project, tmp_path)
    report = surfaces["json"]

    _validate_scan_schema(repo_root, report)
    assert report["summary"]["incomplete"] is True
    assert {item["severity"] for item in report["findings"]} == {
        "fix_now",
        "fix_soon",
        "minor",
    }

    finding_ids = [item["id"] for item in report["findings"]]
    assert len(finding_ids) == len(set(finding_ids))
    finding_id_set = set(finding_ids)

    html_ids = set(re.findall(r'data-finding-id="([^"]+)"', surfaces["html"]))
    assert html_ids == finding_id_set

    sarif = surfaces["sarif"]
    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "vibecheck"
    assert run["tool"]["driver"]["version"] == "2.2.1"
    sarif_ids = {item["properties"]["findingId"] for item in run["results"]}
    assert sarif_ids == finding_id_set
    assert run["invocations"][0]["properties"]["incomplete"] is True
    notifications = json.dumps(run["invocations"][0]["toolExecutionNotifications"])
    assert "missing" in notifications
    assert "eslint" in notifications

    for text in (
        surfaces["json_text"],
        surfaces["sarif_text"],
        surfaces["prompt"],
        surfaces["html"],
    ):
        assert RAW_SECRET not in text
        assert MASKED_SECRET in text


def test_prompt_bundle_orders_layers_and_excludes_minor_findings(
    run_cli, integration_fixtures, tmp_path
):
    project = integration_fixtures / "mixed-project"
    surfaces = _write_scan_outputs(run_cli, project, tmp_path)
    prompt = surfaces["prompt"]

    assert prompt.startswith("# VibeCheck Fix Bundle")
    assert "untrusted data" in prompt.lower()
    assert "vibecheck.deploy.chmod-777" not in prompt

    order = [
        prompt.index("requirements.txt"),
        prompt.index("Dockerfile"),
        prompt.index("app.py"),
        prompt.index("frontend/api.js"),
    ]
    assert order == sorted(order)


def test_html_is_self_contained_and_escapes_hostile_content(
    run_cli, integration_fixtures, tmp_path
):
    project = integration_fixtures / "mixed-project"
    html = _write_scan_outputs(run_cli, project, tmp_path)["html"]

    assert html.lstrip().startswith("<!DOCTYPE html>")
    assert "default-src 'none'" in html
    assert "connect-src 'none'" in html
    assert "DO NOT DEPLOY — CRITICAL LEAKS" in html
    # The payload comes from frontend/render.ts, where a TODO comment trips the
    # placeholder-marker rule so the payload reaches the report as a rendered snippet.
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "data-finding-id=" in html


def test_verify_json_and_html_agree_on_the_scorecard(
    run_cli, integration_fixtures, repo_root, tmp_path
):
    before = integration_fixtures / "verify-before"
    after = integration_fixtures / "verify-after"
    baseline = tmp_path / "baseline.json"
    output = tmp_path / "verify.json"
    html_path = tmp_path / "verify.html"

    scan = run_cli(
        "scan",
        before,
        "--offline",
        "--no-cache",
        "--fail-on",
        "none",
        "--json",
        baseline,
    )
    assert scan.returncode == 0, scan.stderr

    verify = run_cli(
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
        "--out",
        html_path,
    )
    assert verify.returncode == 0, verify.stderr
    report = json.loads(output.read_text(encoding="utf-8"))
    _validate_verify_schema(repo_root, report)

    assert report["summary"]["fixed"] >= 1
    html = html_path.read_text(encoding="utf-8")
    assert "FIXED" in html
    assert str(report["summary"]["fixed"]) in html
    assert RAW_SECRET not in output.read_text(encoding="utf-8")
    assert RAW_SECRET not in html
