"""Protocol tests for the newline-delimited stdio MCP server."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
MAX_FRAME = 1024 * 1024


class FakeDispatcher:
    def __init__(self) -> None:
        self.list_calls = 0
        self.call_calls: list[tuple[str, dict[str, object]]] = []
        self.fail = False

    def list_tools(self) -> list[dict[str, object]]:
        self.list_calls += 1
        return [
            {
                "name": "vibecheck_scan",
                "description": "Scan a project",
                "inputSchema": {
                    "type": "object",
                    "properties": {"path": {"type": "string"}},
                    "required": ["path"],
                    "additionalProperties": False,
                },
            }
        ]

    def call_tool(self, name: str, arguments: dict[str, object]) -> dict[str, object]:
        if self.fail:
            raise RuntimeError("boom")
        self.call_calls.append((name, arguments))
        structured = {"name": name, "arguments": arguments}
        return {
            "content": [{"type": "text", "text": json.dumps(structured, sort_keys=True)}],
            "structuredContent": structured,
            "isError": False,
        }


def _serve(lines: list[str], dispatcher: FakeDispatcher | None = None):
    from vibecheck.mcp_server import serve

    dispatcher = dispatcher or FakeDispatcher()
    stdin = io.StringIO("".join(line + "\n" for line in lines))
    stdout = io.StringIO()
    stderr = io.StringIO()
    serve(stdin, stdout, stderr, dispatcher=dispatcher)
    frames = [json.loads(line) for line in stdout.getvalue().splitlines()]
    return frames, stderr.getvalue(), dispatcher


def _request(method: str, request_id: object = 1, params: object = None) -> str:
    message: dict[str, object] = {"jsonrpc": "2.0", "id": request_id, "method": method}
    if params is not None:
        message["params"] = params
    return json.dumps(message)


def test_initialize_negotiates_protocol_version():
    frames, _, _ = _serve(
        [
            _request(
                "initialize",
                params={
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "1"},
                },
            )
        ]
    )

    assert len(frames) == 1
    result = frames[0]["result"]
    assert frames[0]["jsonrpc"] == "2.0"
    assert frames[0]["id"] == 1
    assert result["protocolVersion"] == "2025-06-18"
    assert result["serverInfo"]["name"] == "vibecheck"
    assert "tools" in result["capabilities"]


def test_initialize_falls_back_when_requested_version_is_unknown():
    frames, _, _ = _serve(
        [
            _request(
                "initialize",
                params={"protocolVersion": "1900-01-01", "capabilities": {}},
            )
        ]
    )

    assert frames[0]["result"]["protocolVersion"] == "2025-06-18"


def test_initialize_accepts_missing_params_and_rejects_wrong_type():
    frames, _, _ = _serve([_request("initialize"), _request("initialize", 2, [])])

    assert frames[0]["result"]["protocolVersion"] == "2025-06-18"
    assert frames[1]["error"]["code"] == -32602


def test_ping_and_request_id_echo():
    frames, _, _ = _serve([_request("ping", "abc-123")])

    assert frames[0] == {"jsonrpc": "2.0", "id": "abc-123", "result": {}}


def test_notifications_are_ignored_and_do_not_get_responses():
    notification = json.dumps(
        {"jsonrpc": "2.0", "method": "notifications/initialized"}
    )
    frames, _, _ = _serve([notification, _request("ping", 9)])

    assert len(frames) == 1
    assert frames[0]["id"] == 9


def test_tools_list_is_cached_and_tools_call_returns_envelope():
    dispatcher = FakeDispatcher()
    frames, _, _ = _serve(
        [
            _request("tools/list", 1),
            _request("tools/list", 2),
            _request(
                "tools/call",
                3,
                {"name": "vibecheck_scan", "arguments": {"path": "."}},
            ),
        ],
        dispatcher,
    )

    assert len(frames) == 3
    assert frames[0]["result"]["tools"] == [
        {
            "name": "vibecheck_scan",
            "description": "Scan a project",
            "inputSchema": {
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
                "additionalProperties": False,
            },
        }
    ]
    assert dispatcher.list_calls == 1
    assert frames[2]["result"]["isError"] is False
    assert frames[2]["result"]["structuredContent"] == {
        "name": "vibecheck_scan",
        "arguments": {"path": "."},
    }


def test_tools_call_forwards_budget_arguments_unchanged():
    dispatcher = FakeDispatcher()
    budget = {
        "path": ".",
        "limit": 5,
        "offset": 10,
        "min_severity": "fix_soon",
        "summary_only": True,
    }
    frames, _, _ = _serve(
        [
            _request(
                "tools/call",
                1,
                {"name": "vibecheck_scan", "arguments": budget},
            )
        ],
        dispatcher,
    )

    assert frames[0]["result"]["isError"] is False
    assert dispatcher.call_calls == [("vibecheck_scan", budget)]
    assert frames[0]["result"]["structuredContent"]["arguments"] == budget


def test_unknown_method_and_unknown_tool_errors():
    frames, _, _ = _serve(
        [
            _request("does/not/exist", 1),
            _request("tools/call", 2, {"name": "nope", "arguments": {}}),
        ]
    )

    assert frames[0]["error"]["code"] == -32601
    assert frames[1]["error"]["code"] == -32602


def test_invalid_json_and_invalid_request_errors():
    frames, _, _ = _serve(
        [
            "{not json",
            json.dumps([{"jsonrpc": "2.0", "id": 1, "method": "ping"}]),
            json.dumps({"id": 2, "method": "ping"}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "ping"}),
        ]
    )

    assert frames[0]["error"]["code"] == -32700
    assert frames[0]["id"] is None
    assert frames[1]["error"]["code"] == -32600
    assert frames[2]["error"]["code"] == -32600
    assert frames[3]["result"] == {}


def test_tools_call_validates_params():
    frames, _, _ = _serve(
        [
            _request("tools/call", 1, {"arguments": {}}),
            _request("tools/call", 2, {"name": 3, "arguments": {}}),
            _request("tools/call", 3, {"name": "vibecheck_scan", "arguments": []}),
        ]
    )

    assert [frame["error"]["code"] for frame in frames] == [-32602, -32602, -32602]


def test_internal_dispatcher_failure_is_reported_without_stdout_pollution():
    dispatcher = FakeDispatcher()
    dispatcher.fail = True
    frames, stderr, _ = _serve(
        [_request("tools/call", 1, {"name": "vibecheck_scan", "arguments": {"path": "."}})],
        dispatcher,
    )

    assert frames[0]["error"]["code"] == -32603
    assert "boom" not in "".join(json.dumps(frame) for frame in frames)
    assert "boom" in stderr or stderr == ""


def test_oversized_frame_is_rejected_and_stream_keeps_going():
    huge = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "ping",
            "params": {"padding": "x" * (MAX_FRAME + 10)},
        }
    )
    frames, _, _ = _serve([huge, _request("ping", 2)])

    assert frames[0]["error"]["code"] == -32600
    assert "1 MiB" in frames[0]["error"]["message"]
    assert frames[1]["result"] == {}


def test_eof_exits_cleanly():
    from vibecheck.mcp_server import serve

    stdout = io.StringIO()
    stderr = io.StringIO()
    serve(io.StringIO(""), stdout, stderr, dispatcher=FakeDispatcher())
    assert stdout.getvalue() == ""


def test_deeply_nested_json_returns_parse_error_and_keeps_serving():
    deep_array = "[" * 100_000 + "]" * 100_000
    frames, _, _ = _serve([deep_array, _request("ping", 2)])

    assert frames[0]["error"]["code"] == -32700
    assert frames[1]["result"] == {}


def test_nonstandard_nan_and_infinity_constants_are_rejected():
    frames, _, _ = _serve(
        [
            '{"jsonrpc":"2.0","id":Infinity,"method":"ping"}',
            '{"jsonrpc":"2.0","id":NaN,"method":"ping"}',
            '{"jsonrpc":"2.0","id":1,"method":"ping","params":{"value":-Infinity}}',
            _request("ping", 4),
        ]
    )

    assert [frame["error"]["code"] for frame in frames[:3]] == [
        -32700,
        -32700,
        -32700,
    ]
    assert frames[3]["result"] == {}


def test_lone_surrogate_id_and_method_do_not_crash_binary_stdio():
    from vibecheck.mcp_server import serve

    wire = (
        b'{"jsonrpc":"2.0","id":"\\ud800","method":"ping"}\n'
        b'{"jsonrpc":"2.0","id":1,"method":"\\ud800"}\n'
        b'{"jsonrpc":"2.0","id":2,"method":"ping"}\n'
    )
    stdin = io.BytesIO(wire)
    stdout = io.BytesIO()
    stderr = io.BytesIO()
    serve(stdin, stdout, stderr, dispatcher=FakeDispatcher())

    frames = [
        json.loads(line)
        for line in stdout.getvalue().decode("utf-8").splitlines()
    ]
    assert frames[0]["error"]["code"] == -32600
    assert frames[0]["id"] is None
    assert frames[1]["error"]["code"] == -32601
    assert frames[2]["result"] == {}


def test_huge_float_id_is_invalid_request():
    frames, _, _ = _serve(['{"jsonrpc":"2.0","id":1e999,"method":"ping"}'])

    assert frames[0]["error"]["code"] == -32600
    assert frames[0]["id"] is None


def test_huge_numeric_id_is_rejected_without_crashing():
    huge = "9" * 1000
    frames, _, _ = _serve(
        [
            f'{{"jsonrpc":"2.0","id":{huge},"method":"ping"}}',
            f'{{"jsonrpc":"2.0","id":-{huge},"method":"ping"}}',
            _request("ping", 3),
        ]
    )

    assert frames[0]["error"]["code"] == -32600
    assert frames[0]["id"] is None
    assert frames[1]["error"]["code"] == -32600
    assert frames[1]["id"] is None
    assert frames[2]["result"] == {}


def _subprocess_env() -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT / "src")
    return env


def test_import_is_silent_in_a_fresh_interpreter():
    proc = subprocess.run(
        [sys.executable, "-c", "import vibecheck.mcp_server"],
        cwd=REPO_ROOT,
        env=_subprocess_env(),
        capture_output=True,
        timeout=15,
        check=True,
    )
    assert proc.stdout == b""
    assert proc.stderr == b""


def test_subprocess_stdout_contains_only_jsonrpc_frames():
    messages = "\n".join(
        [
            _request(
                "initialize",
                params={"protocolVersion": "2025-06-18", "capabilities": {}},
            ),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            _request("ping", 2),
        ]
    ) + "\n"
    proc = subprocess.run(
        [sys.executable, "-c", "from vibecheck.mcp_server import main; main()"],
        input=messages.encode("utf-8"),
        cwd=REPO_ROOT,
        env=_subprocess_env(),
        capture_output=True,
        timeout=15,
        check=True,
    )

    assert proc.returncode == 0
    assert proc.stdout.startswith(b'{"jsonrpc":"2.0"')
    assert b"log" not in proc.stdout.lower()
    frames = [json.loads(line) for line in proc.stdout.decode("utf-8").splitlines()]
    assert [frame["id"] for frame in frames] == [1, 2]
    assert frames[1]["result"] == {}
