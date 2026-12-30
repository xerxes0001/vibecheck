"""Isolated stdio JSON-RPC 2.0 MCP transport for VibeCheck.

Stdout is reserved exclusively for newline-delimited JSON-RPC response frames.
Diagnostics go to stderr. Importing this module writes to neither stream.
"""

from __future__ import annotations

import json
import logging
import math
import sys
from collections.abc import Mapping
from typing import Any, Protocol

from vibecheck import __version__
from vibecheck.redaction import redact_text

MAX_FRAME_BYTES = 1024 * 1024
LATEST_PROTOCOL_VERSION = "2025-06-18"
MAX_SAFE_INTEGER_ID = 2**53 - 1
SUPPORTED_PROTOCOL_VERSIONS = frozenset(
    {"2025-06-18", "2025-03-26", "2024-11-05"}
)


class McpDispatcher(Protocol):
    """The tool surface injected into the protocol loop."""

    def list_tools(self) -> list[dict[str, Any]]: ...

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]: ...


class _ProtocolError(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _encoded_length(value: str | bytes) -> int:
    if isinstance(value, bytes):
        return len(value)
    return len(value.encode("utf-8"))


def _read_frame(stream: Any) -> tuple[str | bytes | None, bool]:
    """Read one newline-delimited frame, capping it at 1 MiB.

    The returned boolean is True when the frame exceeded the cap and was
    drained so later frames can still be processed.
    """
    first = stream.readline(MAX_FRAME_BYTES + 2)
    if first == "" or first == b"":
        return None, False
    binary = isinstance(first, bytes)
    newline = b"\n" if binary else "\n"

    if first.endswith(newline):
        body = first[:-1]
        return body, _encoded_length(body) > MAX_FRAME_BYTES

    if _encoded_length(first) <= MAX_FRAME_BYTES:
        # No newline and shorter than the cap: final line at EOF.
        return first, False

    # Over the cap without a newline: consume the remainder of this frame.
    chunk = first
    while chunk not in ("", b"") and not chunk.endswith(newline):
        chunk = stream.readline(MAX_FRAME_BYTES + 2)
    return "", True


def _write_frame(stream: Any, payload: dict[str, Any]) -> None:
    text = json.dumps(payload, ensure_ascii=True, separators=(",", ":")) + "\n"
    try:
        stream.write(text)
    except TypeError:
        stream.write(text.encode("utf-8"))
    stream.flush()


def _write_diagnostic(stream: Any, message: str) -> None:
    text = f"vibecheck mcp: {redact_text(message)}\n"
    try:
        stream.write(text)
    except TypeError:
        stream.write(text.encode("utf-8"))
    except Exception:  # noqa: BLE001 - diagnostics must never break the protocol
        return
    try:
        stream.flush()
    except Exception:  # noqa: BLE001 - diagnostics must never break the protocol
        return


def _error_response(
    request_id: object, code: int, message: str
) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": code, "message": redact_text(message)},
    }


def _success_response(request_id: object, result: object) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _valid_id(value: object) -> bool:
    if value is None:
        return True
    if isinstance(value, bool):
        return False
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            return False
        return True
    if isinstance(value, int):
        return abs(value) <= MAX_SAFE_INTEGER_ID
    if isinstance(value, float):
        return math.isfinite(value)
    return False


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant: {value}")


class _ToolCache:
    def __init__(self) -> None:
        self.loaded = False
        self.tools: list[dict[str, Any]] = []
        self.names: set[str] = set()

    def get(self, dispatcher: McpDispatcher) -> tuple[list[dict[str, Any]], set[str]]:
        if not self.loaded:
            listed = dispatcher.list_tools()
            if not isinstance(listed, list):
                raise _ProtocolError(-32603, "Internal error: invalid tool list")
            self.tools = listed
            self.names = {
                item["name"]
                for item in listed
                if isinstance(item, Mapping) and isinstance(item.get("name"), str)
            }
            self.loaded = True
        return self.tools, self.names


def _initialize(params: object) -> dict[str, Any]:
    if params is None:
        params = {}
    if not isinstance(params, Mapping):
        raise _ProtocolError(-32602, "Invalid params: initialize params must be an object")
    requested = params.get("protocolVersion", LATEST_PROTOCOL_VERSION)
    if requested is None:
        requested = LATEST_PROTOCOL_VERSION
    if not isinstance(requested, str):
        raise _ProtocolError(
            -32602, "Invalid params: protocolVersion must be a string"
        )
    version = (
        requested if requested in SUPPORTED_PROTOCOL_VERSIONS else LATEST_PROTOCOL_VERSION
    )
    return {
        "protocolVersion": version,
        "capabilities": {"tools": {"listChanged": False}},
        "serverInfo": {"name": "vibecheck", "version": __version__},
        "instructions": (
            "Run VibeCheck's local security checks without writing into the "
            "target project. All tool arguments are validated before use."
        ),
    }


def _handle_request(
    message: Mapping[str, Any],
    request_id: object,
    dispatcher: McpDispatcher,
    cache: _ToolCache,
) -> dict[str, Any]:
    method = message.get("method")
    params = message.get("params")

    if method == "initialize":
        return _success_response(request_id, _initialize(params))
    if method == "ping":
        return _success_response(request_id, {})
    if method == "tools/list":
        if params is not None and not isinstance(params, Mapping):
            raise _ProtocolError(-32602, "Invalid params: params must be an object")
        tools, _ = cache.get(dispatcher)
        return _success_response(request_id, {"tools": tools})
    if method == "tools/call":
        if not isinstance(params, Mapping):
            raise _ProtocolError(-32602, "Invalid params: params must be an object")
        name = params.get("name")
        if not isinstance(name, str) or not name:
            raise _ProtocolError(-32602, "Invalid params: tool name is required")
        arguments = params.get("arguments", {})
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, Mapping):
            raise _ProtocolError(
                -32602, "Invalid params: tool arguments must be an object"
            )
        _, tool_names = cache.get(dispatcher)
        if name not in tool_names:
            raise _ProtocolError(-32602, f"Unknown tool: {name}")
        result = dispatcher.call_tool(name, dict(arguments))
        if not isinstance(result, Mapping):
            raise _ProtocolError(
                -32603, "Internal error: dispatcher returned a non-object result"
            )
        return _success_response(request_id, dict(result))
    raise _ProtocolError(-32601, f"Method not found: {method}")


def _dispatch_line(
    raw: str | bytes,
    dispatcher: McpDispatcher,
    cache: _ToolCache,
    stderr: Any,
) -> dict[str, Any] | None:
    try:
        if isinstance(raw, bytes):
            message = json.loads(
                raw.decode("utf-8"), parse_constant=_reject_json_constant
            )
        else:
            message = json.loads(raw, parse_constant=_reject_json_constant)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        _write_diagnostic(stderr, "parse error")
        return _error_response(None, -32700, "Parse error")

    if not isinstance(message, Mapping):
        return _error_response(None, -32600, "Invalid Request")
    request_id = message.get("id")
    if "id" in message and not _valid_id(request_id):
        return _error_response(None, -32600, "Invalid Request")
    if message.get("jsonrpc") != "2.0":
        return _error_response(
            request_id if "id" in message else None, -32600, "Invalid Request"
        )
    method = message.get("method")
    if not isinstance(method, str) or not method:
        return _error_response(
            request_id if "id" in message else None, -32600, "Invalid Request"
        )

    # A request without an id is a JSON-RPC notification; never reply.
    if "id" not in message:
        return None

    try:
        return _handle_request(message, request_id, dispatcher, cache)
    except _ProtocolError as error:
        return _error_response(request_id, error.code, error.message)
    except Exception as error:  # noqa: BLE001 - isolate malformed tool failures
        _write_diagnostic(stderr, f"internal error: {error}")
        return _error_response(request_id, -32603, "Internal error")


def serve(
    stdin: Any,
    stdout: Any,
    stderr: Any,
    *,
    dispatcher: McpDispatcher,
) -> None:
    """Serve newline-delimited JSON-RPC 2.0 messages until EOF."""
    cache = _ToolCache()
    while True:
        raw, too_large = _read_frame(stdin)
        if raw is None:
            return
        if too_large:
            _write_diagnostic(stderr, "frame exceeds 1 MiB")
            _write_frame(
                stdout,
                _error_response(
                    None, -32600, "Invalid Request: message exceeds 1 MiB frame limit"
                ),
            )
            continue
        if raw in ("", b""):
            continue
        if isinstance(raw, bytes):
            raw_no_cr = raw.rstrip(b"\r")
        else:
            raw_no_cr = raw.rstrip("\r")
        if not raw_no_cr.strip():
            continue
        response = _dispatch_line(raw_no_cr, dispatcher, cache, stderr)
        if response is None:
            continue
        try:
            json.dumps(response, ensure_ascii=True, separators=(",", ":"))
        except (TypeError, ValueError, RecursionError) as error:
            _write_diagnostic(stderr, f"internal serialization error: {error}")
            response = _error_response(response.get("id"), -32603, "Internal error")
        _write_frame(stdout, response)


class _DefaultDispatcher:
    def __init__(self) -> None:
        self._tools: list[dict[str, Any]] | None = None

    def list_tools(self) -> list[dict[str, Any]]:
        if self._tools is None:
            from vibecheck import mcp_tools

            self._tools = mcp_tools.list_tools()
        return self._tools

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        from vibecheck import mcp_tools

        return mcp_tools.call_tool(name, arguments)


def main() -> None:
    """Run the MCP server over the process's binary stdio streams."""
    logging.basicConfig(
        stream=sys.stderr,
        level=logging.WARNING,
        format="vibecheck mcp: %(message)s",
    )
    stdin = getattr(sys.stdin, "buffer", sys.stdin)
    stdout = getattr(sys.stdout, "buffer", sys.stdout)
    stderr = getattr(sys.stderr, "buffer", sys.stderr)
    serve(stdin, stdout, stderr, dispatcher=_DefaultDispatcher())


if __name__ == "__main__":
    main()
