"""End-to-end MCP integration for the v2.2 ``vibecheck_brief`` tool."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURE = REPO_ROOT / "tests" / "fixtures" / "integration_v22" / "surface_app"
SCHEMA_PATH = REPO_ROOT / "src" / "vibecheck" / "schemas" / "brief-2.2.schema.json"
RAW_SECRET = "AKIA1234567890B3VC"
MACHINE_PATH_MARKERS = ("/root/", "/home/", "/tmp/", "\\Users\\")
EXPECTED_TOOLS = (
    "vibecheck_scan",
    "vibecheck_verify",
    "vibecheck_explain_rule",
    "vibecheck_check_packages",
    "vibecheck_deploy_readiness",
    "vibecheck_map",
    "vibecheck_trace_flow",
    "vibecheck_brief",
)


def _frame(payload: dict) -> str:
    return json.dumps(payload, separators=(",", ":")) + "\n"


def _initialize() -> dict:
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "vibecheck-v22-e2e", "version": "1"},
        },
    }


def _call_payload(response: dict) -> dict:
    assert response["isError"] is False, response["content"]
    structured = response["structuredContent"]
    assert json.loads(response["content"][0]["text"]) == structured
    return structured


def _validate_brief_schema(payload: dict) -> None:
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(schema).validate(payload)


def test_mcp_stdio_lists_eight_tools_and_returns_brief(
    run_cli, tree_snapshot
) -> None:
    before = tree_snapshot(FIXTURE)
    requests = [
        _initialize(),
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "vibecheck_brief",
                "arguments": {
                    "path": str(FIXTURE),
                    "mode": "interview",
                    "offline": True,
                    "max_questions": 10,
                    "lens": None,
                },
            },
        },
    ]
    result = run_cli(
        "mcp", input_text="".join(_frame(item) for item in requests)
    )

    assert result.returncode == 0, result.stderr
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    responses = [json.loads(line) for line in lines]
    assert [item.get("id") for item in responses] == [1, 2, 3]
    assert all("error" not in item for item in responses)
    assert responses[0]["result"]["serverInfo"]["version"] == "2.2.1"

    tools = responses[1]["result"]["tools"]
    assert tuple(tool["name"] for tool in tools) == EXPECTED_TOOLS
    brief_tool = tools[-1]
    schema = brief_tool["inputSchema"]
    assert schema["required"] == ["path"]
    assert schema["additionalProperties"] is False
    assert schema["properties"]["mode"]["default"] == "overview"
    assert schema["properties"]["offline"]["default"] is True
    assert schema["properties"]["max_questions"]["default"] == 10
    assert schema["properties"]["lens"]["default"] is None

    payload = _call_payload(responses[2]["result"])
    _validate_brief_schema(payload)
    canonical = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    assert len(canonical) <= 32_000
    assert payload["schema_version"] == "2.2"
    assert payload["target"] == "surface_app"
    assert payload["mode"] == "interview"
    assert payload["ai_status"]["state"] == "disabled"
    assert len(payload["posture"]["lens_scorecards"]) == 4
    assert payload["flows"][0]["method"] == "GET"
    assert payload["flows"][0]["path"] == "/api/status"
    assert 1 <= len(payload["questions"]) <= 10
    assert RAW_SECRET not in canonical
    for marker in MACHINE_PATH_MARKERS:
        assert marker not in canonical
    assert tree_snapshot(FIXTURE) == before


def test_mcp_brief_supports_lens_subset_and_reports_bad_paths(run_cli) -> None:
    requests = [
        _initialize(),
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "vibecheck_brief",
                "arguments": {
                    "path": str(FIXTURE),
                    "lens": "ops",
                    "max_questions": 3,
                    "offline": True,
                },
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "vibecheck_brief",
                "arguments": {"path": str(FIXTURE / "does-not-exist")},
            },
        },
    ]
    result = run_cli(
        "mcp", input_text="".join(_frame(item) for item in requests)
    )

    assert result.returncode == 0, result.stderr
    responses = [
        json.loads(line)
        for line in result.stdout.splitlines()
        if line.strip()
    ]
    assert [item.get("id") for item in responses] == [1, 2, 3]

    subset = _call_payload(responses[1]["result"])
    assert [
        scorecard["lens"]
        for scorecard in subset["posture"]["lens_scorecards"]
    ] == ["ops"]
    assert 1 <= len(subset["questions"]) <= 3

    invalid = responses[2]["result"]
    assert invalid["isError"] is True
    assert invalid["content"][0]["type"] == "text"
    assert "path does not exist" in invalid["content"][0]["text"]
