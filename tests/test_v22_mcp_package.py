"""Wave 1 tests for the MCP tools package and budget helpers."""

from __future__ import annotations


def test_mcp_package_keeps_seven_tools_and_budget_helpers() -> None:
    from vibecheck.mcp_tools import _serialized_size, _trim_map_payload, list_tools
    from vibecheck.mcp_tools.registry import build_registry

    assert callable(build_registry)

    names = [tool["name"] for tool in list_tools()]
    assert names == [
        "vibecheck_scan",
        "vibecheck_verify",
        "vibecheck_explain_rule",
        "vibecheck_check_packages",
        "vibecheck_deploy_readiness",
        "vibecheck_map",
        "vibecheck_trace_flow",
        "vibecheck_brief",
    ]
    assert callable(_serialized_size)
    assert callable(_trim_map_payload)
