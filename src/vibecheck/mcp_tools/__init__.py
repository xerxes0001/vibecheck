"""Strict, fully redacted MCP tool handlers for VibeCheck."""

from __future__ import annotations

from vibecheck.mcp_tools.envelopes import _serialized_size, _trim_map_payload
from vibecheck.mcp_tools.registry import (
    _HANDLERS,
    _TOOLS,
    build_registry,
    call_tool,
    list_tools,
)
from vibecheck.mcp_tools.validation import (
    ServiceUnavailableError,
    ToolArgumentError,
    UnknownToolError,
)

__all__ = [
    "_HANDLERS",
    "_TOOLS",
    "ServiceUnavailableError",
    "ToolArgumentError",
    "UnknownToolError",
    "_serialized_size",
    "_trim_map_payload",
    "build_registry",
    "call_tool",
    "list_tools",
]
