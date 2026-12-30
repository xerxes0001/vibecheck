"""Adversarial MCP protocol and tool-schema tests."""

from __future__ import annotations

import io
import json
from pathlib import Path

from vibecheck import mcp_tools
from vibecheck.mcp_server import MAX_FRAME_BYTES, serve


class _Dispatcher:
    def list_tools(self):
        return mcp_tools.list_tools()

    def call_tool(self, name: str, arguments: dict[str, object]):
        return mcp_tools.call_tool(name, arguments)


def _serve(lines: list[str]):
    stdin = io.StringIO("".join(line + "\n" for line in lines))
    stdout = io.StringIO()
    stderr = io.StringIO()
    serve(stdin, stdout, stderr, dispatcher=_Dispatcher())
    frames = [json.loads(line) for line in stdout.getvalue().splitlines()]
    return frames, stderr.getvalue()


def _request(request_id: int, method: str, params: dict | None = None) -> str:
    message: dict[str, object] = {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": method,
    }
    if params is not None:
        message["params"] = params
    return json.dumps(message)


def test_real_mcp_server_rejects_hostile_tool_arguments_without_crashing(tmp_path: Path):
    project = tmp_path / "project"
    project.mkdir()
    marker = tmp_path / "must-not-write"
    frames, _ = _serve(
        [
            _request(
                1,
                "tools/call",
                {
                    "name": "vibecheck_scan",
                    "arguments": {
                        "path": str(project),
                        "offline": True,
                        "extra": "must be rejected",
                    },
                },
            ),
            _request(
                2,
                "tools/call",
                {
                    "name": "vibecheck_scan",
                    "arguments": {
                        "path": str(project),
                        "offline": True,
                        "fail_on": "critical",
                    },
                },
            ),
            _request(
                3,
                "tools/call",
                {
                    "name": "vibecheck_scan",
                    "arguments": {"path": "../../does-not-exist"},
                },
            ),
            _request(
                4,
                "tools/call",
                {
                    "name": "vibecheck_verify",
                    "arguments": {
                        "path": str(project),
                        "git_base": f"--output={marker}",
                    },
                },
            ),
            _request(5, "ping"),
        ]
    )

    assert len(frames) == 5
    for frame in frames[:4]:
        assert frame["result"]["isError"] is True
    assert frames[4]["result"] == {}
    assert not marker.exists()


def test_mcp_oversized_frame_is_drained_and_server_keeps_serving():
    oversized = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "ping",
            "params": {"padding": "x" * (MAX_FRAME_BYTES + 100)},
        }
    )

    frames, stderr = _serve([oversized, _request(2, "ping")])

    assert frames[0]["error"]["code"] == -32600
    assert "1 MiB" in frames[0]["error"]["message"]
    assert frames[1] == {"jsonrpc": "2.0", "id": 2, "result": {}}
    assert "frame exceeds 1 MiB" in stderr


def _token(*parts: str) -> str:
    return "".join(parts)


def test_mcp_scan_redacts_secret_shaped_paths_and_file_content(tmp_path: Path):
    raw = _token("AKIA", "1234567890", "B3VCAB")
    project = tmp_path / "project"
    project.mkdir()
    (project / f"prefix_{raw}.py").write_text(f'API_KEY = "{raw}"\n', encoding="utf-8")

    response = mcp_tools.call_tool(
        "vibecheck_scan",
        {"path": str(project), "offline": True, "fail_on": "none"},
    )

    assert response["isError"] is False
    serialized = json.dumps(response)
    assert raw not in serialized
    assert "************" in serialized