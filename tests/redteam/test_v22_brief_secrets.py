"""Zero-leak secret coverage across every v2.2 brief projection."""

from __future__ import annotations

import dataclasses
import json
import sys
from pathlib import Path

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "fixtures" / "redteam" / "v22"),
)

from builders import hostile_payloads, hostile_repo

from vibecheck.brief.ai_coach import build_ai_coach_packet, render_ai_dry_run
from vibecheck.brief.engine import build_brief, collect_brief_inputs
from vibecheck.brief.models import brief_to_json
from vibecheck.config import load_config
from vibecheck.export.brief_markdown import render_brief_markdown
from vibecheck.mcp_tools import call_tool
from vibecheck.report.brief_html import render_brief_html

_SECRET_KEYS = (
    "secret_aws",
    "secret_openai",
    "secret_short",
    "secret_bearer",
    "credential_url",
)
_TEMP_MARKERS = ("/tmp/", "/root/", "/home/", "C:\\Users\\")


def _offline_config(root: Path):
    return dataclasses.replace(
        load_config(root),
        offline=True,
        fail_on=None,
        cache_enabled=False,
    )


def _snapshot(root: Path) -> dict[str, bytes]:
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def _assert_no_secrets(text: str, payloads: dict[str, str]) -> None:
    for key in _SECRET_KEYS:
        assert payloads[key] not in text, key


def test_secrets_never_reach_any_direct_brief_or_ai_surface(
    tmp_path: Path,
) -> None:
    payloads = hostile_payloads()
    target = hostile_repo(tmp_path / "hostile-target")
    inputs = collect_brief_inputs(
        target,
        config=_offline_config(target),
        lens_selection=("all",),
    )
    report = build_brief(
        inputs.graph,
        inputs.scan_report,
        inputs.lens_run,
        mode="interview",
        max_questions=10,
    )
    packet = build_ai_coach_packet(
        report,
        inputs.graph,
        inputs.files,
        mode="interview",
        max_files=8,
    )
    surfaces = {
        "json": brief_to_json(report),
        "html": render_brief_html(report),
        "markdown": render_brief_markdown(report),
        "dry-run": render_ai_dry_run(packet),
        "prompt": json.dumps(packet.messages, ensure_ascii=False),
    }

    for name, text in surfaces.items():
        _assert_no_secrets(text, payloads)
        for marker in _TEMP_MARKERS:
            assert marker not in text, (name, marker)
    assert "API_TOKEN" in surfaces["markdown"]


def test_cli_mcp_and_ai_dry_run_never_leak_secrets(
    tmp_path: Path, run_cli
) -> None:
    payloads = hostile_payloads()
    target = hostile_repo(tmp_path / "hostile-cli-target")
    before = _snapshot(target)

    json_run = run_cli(
        "brief",
        target,
        "--offline",
        "--ai-dry-run",
        "--mode",
        "interview",
        "--max-questions",
        "10",
        "--json",
        "-",
    )
    assert json_run.returncode == 0, json_run.stderr
    payload = json.loads(json_run.stdout)
    assert payload["ai_status"]["dry_run"] is True
    assert payload["ai_status"]["state"] == "skipped"
    _assert_no_secrets(json_run.stdout + json_run.stderr, payloads)

    markdown_run = run_cli(
        "brief",
        target,
        "--offline",
        "--mode",
        "interview",
        "--markdown",
        "-",
    )
    assert markdown_run.returncode == 0, markdown_run.stderr
    _assert_no_secrets(markdown_run.stdout + markdown_run.stderr, payloads)

    html_path = tmp_path / "hostile-brief.html"
    html_run = run_cli(
        "brief",
        target,
        "--offline",
        "--mode",
        "interview",
        "--out",
        html_path,
    )
    assert html_run.returncode == 0, html_run.stderr
    _assert_no_secrets(
        html_path.read_text(encoding="utf-8") + html_run.stdout + html_run.stderr,
        payloads,
    )

    envelope = call_tool(
        "vibecheck_brief",
        {
            "path": str(target),
            "mode": "interview",
            "offline": True,
            "max_questions": 10,
            "lens": "all",
        },
    )
    assert envelope["isError"] is False, envelope.get("content")
    text = envelope["content"][0]["text"]
    assert json.loads(text) == envelope["structuredContent"]
    assert len(text) <= 32_000
    _assert_no_secrets(text, payloads)
    for marker in _TEMP_MARKERS:
        assert marker not in text, marker
    assert _snapshot(target) == before
