"""MCP stdio smoke test (Task 38)."""

from __future__ import annotations

import json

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


def test_mcp_stdio_initialize_list_and_scan(
    run_cli, integration_fixtures, tree_snapshot, tmp_path
):
    project = integration_fixtures / "clean-project"
    before = tree_snapshot(project)

    stdin = "".join(
        [
            _frame(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": {"name": "vibecheck-e2e", "version": "1"},
                    },
                }
            ),
            _frame(
                {
                    "jsonrpc": "2.0",
                    "method": "notifications/initialized",
                }
            ),
            _frame({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            _frame(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "vibecheck_scan",
                        "arguments": {
                            "path": str(project),
                            "offline": True,
                            "fail_on": "none",
                        },
                    },
                }
            ),
        ]
    )

    result = run_cli("mcp", input_text=stdin)

    assert result.returncode == 0, result.stderr
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    responses = [json.loads(line) for line in lines]
    assert all(item["jsonrpc"] == "2.0" for item in responses)
    assert [item["id"] for item in responses] == [1, 2, 3]

    initialize = responses[0]["result"]
    assert initialize["protocolVersion"] == "2025-06-18"
    assert initialize["serverInfo"]["name"] == "vibecheck"
    assert initialize["serverInfo"]["version"] == "2.2.1"

    tools = responses[1]["result"]["tools"]
    assert tuple(item["name"] for item in tools) == EXPECTED_TOOLS
    for tool in tools:
        assert tool["inputSchema"]["additionalProperties"] is False

    call = responses[2]["result"]
    assert call["isError"] is False
    structured = call["structuredContent"]
    assert structured["report"]["schema_version"] == "2.0"
    assert structured["exit_code"] in (0, 1)
    text_payload = json.loads(call["content"][0]["text"])
    assert text_payload == structured

    assert tree_snapshot(project) == before
