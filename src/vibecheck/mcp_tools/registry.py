"""MCP tool registry, argument dispatch, and optional Wave 2 brief discovery."""

from __future__ import annotations

import importlib.util
from collections.abc import Callable, Mapping
from typing import Any

from vibecheck.config import ConfigError
from vibecheck.mcp_tools.envelopes import _error_envelope, _success_envelope
from vibecheck.mcp_tools.tools_graph import HANDLERS as GRAPH_HANDLERS
from vibecheck.mcp_tools.tools_graph import TOOL_SPECS as GRAPH_TOOL_SPECS
from vibecheck.mcp_tools.tools_scan import HANDLERS as SCAN_HANDLERS
from vibecheck.mcp_tools.tools_scan import TOOL_SPECS as SCAN_TOOL_SPECS
from vibecheck.mcp_tools.validation import (
    ServiceUnavailableError,
    ToolArgumentError,
    UnknownToolError,
    _validate_arguments,
    _validate_verify_source,
)


def _discover_brief() -> tuple[tuple[dict[str, Any], ...], dict[str, Callable[[Mapping[str, Any]], dict[str, Any]]]]:
    if importlib.util.find_spec("vibecheck.mcp_tools.tools_brief") is None:
        return (), {}
    module = __import__("vibecheck.mcp_tools.tools_brief", fromlist=["TOOL_SPECS", "HANDLERS"])
    return tuple(getattr(module, "TOOL_SPECS", ())), dict(getattr(module, "HANDLERS", {}))


def build_registry() -> tuple[tuple[dict[str, Any], ...], dict[str, Callable[[Mapping[str, Any]], dict[str, Any]]]]:
    brief_specs, brief_handlers = _discover_brief()
    specs = (*SCAN_TOOL_SPECS, *GRAPH_TOOL_SPECS, *brief_specs)
    handlers = {**SCAN_HANDLERS, **GRAPH_HANDLERS, **brief_handlers}
    return specs, handlers


_TOOLS, _HANDLERS = build_registry()
_TOOLS_BY_NAME: dict[str, dict[str, Any]] = {tool["name"]: tool for tool in _TOOLS}


def list_tools() -> list[dict[str, Any]]:
    """Return the deterministic MCP tool descriptor list."""
    return [dict(tool) for tool in _TOOLS]


def call_tool(name: str, arguments: object) -> dict[str, Any]:
    """Validate and execute one MCP tool, returning an MCP tool envelope."""
    tool = _TOOLS_BY_NAME.get(name)
    if tool is None:
        raise UnknownToolError(f"Unknown tool: {name}")
    try:
        normalized = _validate_arguments(tool, arguments)
        if name == "vibecheck_verify":
            _validate_verify_source(normalized)
        handler = _HANDLERS[name]
        structured = handler(normalized)
    except ToolArgumentError as error:
        return _error_envelope(error)
    except ConfigError as error:
        return _error_envelope(f"Invalid configuration: {error}")
    except ServiceUnavailableError as error:
        return _error_envelope(error)
    except Exception as error:  # noqa: BLE001 - tool failures never kill the protocol
        return _error_envelope(f"Tool failed: {error}")
    return _success_envelope(structured)
