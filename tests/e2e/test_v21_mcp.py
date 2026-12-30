"""End-to-end stdio MCP integration for the v2.1 graph tools."""

from __future__ import annotations

import json
from pathlib import Path

FIXTURE = (
    Path(__file__).resolve().parents[1]
    / "fixtures"
    / "integration_v21"
    / "multi_surface_app"
)


def _frame(payload: dict) -> str:
    return json.dumps(payload, separators=(",", ":")) + "\n"


def test_mcp_stdio_map_and_trace_smoke(run_cli, tree_snapshot) -> None:
    before = tree_snapshot(FIXTURE)
    requests = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "vibecheck-v21-e2e", "version": "1"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "vibecheck_map",
                "arguments": {
                    "path": str(FIXTURE),
                    "offline": True,
                    "detail": "clustered",
                    "max_nodes": 20,
                    "lens": "all",
                },
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "vibecheck_map",
                "arguments": {
                    "path": str(FIXTURE),
                    "offline": True,
                    "detail": "clustered",
                    "max_nodes": 3,
                    "lens": None,
                },
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "vibecheck_trace_flow",
                "arguments": {
                    "path": str(FIXTURE),
                    "target": "app.py",
                    "offline": True,
                },
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "vibecheck_trace_flow",
                "arguments": {
                    "path": str(FIXTURE),
                    "target": "not-a-real-node",
                    "offline": True,
                },
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "vibecheck_map",
                "arguments": {"path": str(FIXTURE), "unexpected": True},
            },
        },
    ]
    result = run_cli("mcp", input_text="".join(_frame(item) for item in requests))
    assert result.returncode == 0, result.stderr

    lines = [line for line in result.stdout.splitlines() if line.strip()]
    assert len(lines) == 7
    responses = [json.loads(line) for line in lines]
    assert all(item["jsonrpc"] == "2.0" for item in responses)
    assert [item["id"] for item in responses] == [1, 2, 3, 4, 5, 6, 7]
    assert all("error" not in item for item in responses)
    assert len(result.stdout.encode("utf-8")) < 100_000

    tools = responses[1]["result"]["tools"]
    tool_names = [tool["name"] for tool in tools]
    assert tool_names == [
        "vibecheck_scan",
        "vibecheck_verify",
        "vibecheck_explain_rule",
        "vibecheck_check_packages",
        "vibecheck_deploy_readiness",
        "vibecheck_map",
        "vibecheck_trace_flow",
        "vibecheck_brief",
    ]
    assert all(
        tool["inputSchema"]["additionalProperties"] is False for tool in tools
    )

    full_call = responses[2]["result"]
    assert full_call["isError"] is False
    full_map = full_call["structuredContent"]
    assert full_map["schema_version"] == "2.1"
    assert full_map["detail"] == "clustered"
    assert len(full_map["nodes"]) <= 20
    assert len(full_map["lens_scorecards"]) == 4
    assert full_map["truncation"]["total"] == full_map["node_count"]
    assert len(json.dumps(full_map, separators=(",", ":"))) <= 32_000

    budgeted_call = responses[3]["result"]
    assert budgeted_call["isError"] is False
    budgeted = budgeted_call["structuredContent"]
    assert len(budgeted["nodes"]) == 3
    assert budgeted["truncated"] is True
    assert budgeted["truncation"] == {
        "shown": 3,
        "total": budgeted["node_count"],
        "max_nodes": 3,
        "omitted_nodes": budgeted["node_count"] - 3,
    }
    shown_ids = {node["id"] for node in budgeted["nodes"]}
    assert all(
        edge["source"] in shown_ids and edge["target"] in shown_ids
        for edge in budgeted["edges"]
    )
    assert budgeted["lens_scorecards"] == []

    trace_call = responses[4]["result"]
    assert trace_call["isError"] is False
    trace = trace_call["structuredContent"]
    assert trace["schema_version"] == "2.1"
    assert trace["target"]["file"] == "app.py"
    assert trace["matches"] == 1
    assert trace["edges"]

    missing_call = responses[5]["result"]
    assert missing_call["isError"] is False
    missing = missing_call["structuredContent"]
    assert missing["target"] is None
    assert missing["matches"] == 0

    invalid_call = responses[6]["result"]
    assert invalid_call["isError"] is True
    assert "unexpected" in invalid_call["content"][0]["text"].lower()

    assert tree_snapshot(FIXTURE) == before
