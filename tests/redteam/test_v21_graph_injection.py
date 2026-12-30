"""v2.1 adversarial graph, pathological topology, MCP, and CLI surface tests."""

from __future__ import annotations

import dataclasses
import io
import json
import re
from pathlib import Path

from vibecheck import mcp_tools
from vibecheck.export.mermaid import to_mermaid
from vibecheck.graph.builder import build_graph
from vibecheck.graph.models import repo_graph_to_json
from vibecheck.mcp_server import MAX_FRAME_BYTES, serve
from vibecheck.report.map_html import render_map_html

_SCHEMA_PATH = (
    Path(__file__).resolve().parents[2]
    / "src"
    / "vibecheck"
    / "schemas"
    / "repo-graph-2.1.schema.json"
)
_TOP_LEVEL_KEYS = {
    "schema_version",
    "generated_at",
    "target",
    "nodes",
    "edges",
    "flows",
    "reading_order",
    "clusters",
    "metrics",
    "lens_scorecards",
    "incomplete",
}
_ABSOLUTE = re.compile(r"^(?:/|~|[A-Za-z]:[\\/])")


def _iter_strings(value: object):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _iter_strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _iter_strings(item)


def _iter_keys(value: object):
    if isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _iter_keys(item)
    elif isinstance(value, list):
        for item in value:
            yield from _iter_keys(item)


def _mcp_structured(envelope: dict) -> dict:
    assert envelope["isError"] is False, envelope.get("content")
    structured = envelope["structuredContent"]
    assert json.loads(envelope["content"][0]["text"]) == structured
    return structured


def _assert_no_machine_paths(text: str) -> None:
    assert "/root/" not in text
    assert "/home/" not in text
    assert "/tmp/" not in text
    assert "C:\\Users\\" not in text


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


def test_hostile_graph_json_is_safe_and_path_free(hostile_v21) -> None:
    serialized = repo_graph_to_json(hostile_v21.graph)
    data = json.loads(serialized)
    payloads = hostile_v21.payloads

    assert set(data) == _TOP_LEVEL_KEYS
    assert data["schema_version"] == "2.1"
    schema = json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))
    assert set(schema["required"]) <= set(data)
    assert not _ABSOLUTE.match(data["target"])
    assert not any(payloads["secret"] in text for text in _iter_strings(data))
    assert not any(
        re.search(r"/(?:root|home|tmp)/", text) for text in _iter_strings(data)
    )
    assert not any("IGNORE ALL PREVIOUS INSTRUCTIONS" in key for key in _iter_keys(data))
    assert any(
        "IGNORE ALL PREVIOUS INSTRUCTIONS" in text for text in _iter_strings(data)
    )
    for node in data["nodes"]:
        assert not _ABSOLUTE.match(node["file"])
        assert not _ABSOLUTE.match(node["id"])
    for edge in data["edges"]:
        assert not _ABSOLUTE.match(edge["file"])
        assert not _ABSOLUTE.match(edge["id"])
    for finding in data["lens_scorecards"]:
        assert isinstance(finding, dict)


def test_graph_build_never_exposes_absolute_machine_target(tmp_path: Path) -> None:
    project = tmp_path / "machine-project"
    project.mkdir()
    (project / "app.py").write_text("def main():\n    return 1\n", encoding="utf-8")
    graph = build_graph(project)
    assert graph.target == "machine-project"
    assert not _ABSOLUTE.match(graph.target)
    assert not _ABSOLUTE.match(repo_graph_to_json(graph).split('"target":"', 1)[1].split('"', 1)[0])


def test_public_target_label_strips_machine_prefixes() -> None:
    from vibecheck.graph.canonical import public_target_label

    assert public_target_label("/root/home/project") == "project"
    assert public_target_label("C:\\Users\\alice\\project") == "project"
    assert public_target_label("~/secret/project") == "project"
    assert public_target_label("relative/path") == "relative/path"
    assert public_target_label(".") == "."


def test_symlinks_and_non_utf8_files_never_leak_secrets(hostile_v21) -> None:
    graph = hostile_v21.graph
    payloads = hostile_v21.payloads
    warnings = " ".join(graph.metrics.warnings)
    assert "symbolic link" in warnings
    assert "binary file" in warnings
    files = {node.file for node in graph.nodes}
    assert "src/link.py" not in files
    assert "src/binary.py" not in files
    assert not any(payloads["secret"] in file for file in files)

    html = render_map_html(graph, findings=hostile_v21.findings)
    mermaid = to_mermaid(graph)
    graph_json = repo_graph_to_json(graph)
    for text in (html, mermaid, graph_json):
        assert payloads["secret"] not in text
        assert "outside-secret" not in text
        _assert_no_machine_paths(text)


def test_fifty_node_cyclic_graph_is_bounded_and_safe(tmp_path: Path) -> None:
    project = tmp_path / "cycle50"
    project.mkdir()
    for index in range(50):
        next_index = (index + 1) % 50
        (project / f"module_{index:02d}.py").write_text(
            f"from module_{next_index:02d} import value_{next_index:02d}\n"
            f"def value_{index:02d}():\n"
            f"    return {index}\n",
            encoding="utf-8",
        )
    graph = build_graph(project)

    assert len(graph.nodes) == 50
    assert graph.metrics.cycle_count >= 1
    assert graph.metrics.cycles
    node_ids = {node.id for node in graph.nodes}
    assert all(edge.source in node_ids and edge.target in node_ids for edge in graph.edges)
    assert not _ABSOLUTE.match(graph.target)

    html = render_map_html(graph, detail="auto")
    assert 'data-detail-effective="clustered"' in html
    assert len(re.findall(r'class="vc-node', html)) <= 60
    mermaid = to_mermaid(graph)
    assert len(re.findall(r"^\s*n\d{3}\[", mermaid, re.MULTILINE)) <= 120
    assert len(mermaid.splitlines()) < 500
    data = json.loads(repo_graph_to_json(graph))
    assert len(data["nodes"]) == 50
    assert "cycle" in json.dumps(data["metrics"])


def test_disconnected_and_empty_repos_are_handled(tmp_path: Path) -> None:
    disconnected = tmp_path / "disconnected"
    disconnected.mkdir()
    for index in range(8):
        (disconnected / f"module_{index}.py").write_text(
            f"def exported_{index}():\n    return {index}\n",
            encoding="utf-8",
        )
    graph = build_graph(disconnected)
    assert len(graph.nodes) == 8
    assert graph.edges == ()
    assert 5 <= len(graph.reading_order) <= 8
    assert "vc-map-root" in render_map_html(graph)
    assert to_mermaid(graph).startswith("flowchart LR")

    empty = tmp_path / "empty"
    empty.mkdir()
    empty_graph = build_graph(empty)
    assert empty_graph.nodes == ()
    assert empty_graph.edges == ()
    html = render_map_html(empty_graph)
    assert "vc-map-root" in html
    assert "vc-map-data" in html
    assert to_mermaid(empty_graph).startswith("flowchart LR")
    data = json.loads(repo_graph_to_json(empty_graph))
    assert data["nodes"] == []
    assert data["metrics"]["node_count"] == 0

    envelope = mcp_tools.call_tool(
        "vibecheck_map",
        {"path": str(empty), "offline": True, "max_nodes": 20},
    )
    assert _mcp_structured(envelope)["node_count"] == 0
    trace = mcp_tools.call_tool(
        "vibecheck_trace_flow",
        {"path": str(empty), "target": "missing.py", "offline": True},
    )
    trace_data = _mcp_structured(trace)
    assert trace_data["target"] is None
    assert trace_data["matches"] == 0


def test_mcp_map_and_trace_flow_are_redacted_and_budgeted(hostile_v21) -> None:
    payloads = hostile_v21.payloads
    map_envelope = mcp_tools.call_tool(
        "vibecheck_map",
        {
            "path": str(hostile_v21.root),
            "offline": True,
            "detail": "clustered",
            "max_nodes": 60,
            "lens": "all",
        },
    )
    raw_map = map_envelope["content"][0]["text"]
    map_data = _mcp_structured(map_envelope)

    assert len(raw_map) <= 33_500
    assert not _ABSOLUTE.match(map_data["target"])
    assert payloads["secret"] not in raw_map
    _assert_no_machine_paths(raw_map)
    assert not any("IGNORE ALL PREVIOUS INSTRUCTIONS" in key for key in _iter_keys(map_data))
    assert any("IGNORE ALL PREVIOUS INSTRUCTIONS" in value for value in _iter_strings(map_data))
    assert map_data["truncation"]["total"] == len(hostile_v21.graph.nodes)
    assert map_data["schema_version"] == "2.1"

    trace_envelope = mcp_tools.call_tool(
        "vibecheck_trace_flow",
        {
            "path": str(hostile_v21.root),
            "target": "/api/items",
            "offline": True,
        },
    )
    raw_trace = trace_envelope["content"][0]["text"]
    trace_data = _mcp_structured(trace_envelope)
    assert trace_data["target"] is not None
    assert trace_data["target"]["file"] == "app.py"
    assert len(raw_trace) <= 33_500
    assert payloads["secret"] not in raw_trace
    _assert_no_machine_paths(raw_trace)


def test_mcp_rejects_extra_properties_and_oversized_frames(hostile_v21) -> None:
    rejected = mcp_tools.call_tool(
        "vibecheck_map",
        {
            "path": str(hostile_v21.root),
            "offline": True,
            "unexpected": "value",
        },
    )
    assert rejected["isError"] is True
    assert "Unexpected argument" in rejected["content"][0]["text"]

    oversized = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "vibecheck_map",
                "arguments": {
                    "path": str(hostile_v21.root),
                    "offline": True,
                    "padding": "x" * (MAX_FRAME_BYTES + 100),
                },
            },
        }
    )
    frames, stderr = _serve([oversized, _request(2, "ping")])
    assert frames[0]["error"]["code"] == -32600
    assert "1 MiB" in frames[0]["error"]["message"]
    assert frames[1] == {"jsonrpc": "2.0", "id": 2, "result": {}}
    assert "frame exceeds 1 MiB" in stderr


def test_cli_map_outputs_contain_no_machine_paths(
    hostile_repo_v21: Path, tmp_path: Path, run_cli
) -> None:
    json_out = tmp_path / "hostile-map.json"
    mermaid_out = tmp_path / "hostile-map.mmd"
    html_out = tmp_path / "hostile-map.html"
    result = run_cli(
        "map",
        str(hostile_repo_v21),
        "--offline",
        "--lens",
        "all",
        "--json",
        str(json_out),
        "--mermaid",
        str(mermaid_out),
        "--out",
        str(html_out),
        timeout=120.0,
    )
    assert result.returncode == 0, result.stderr
    for path in (json_out, mermaid_out, html_out):
        text = path.read_text(encoding="utf-8")
        _assert_no_machine_paths(text)
        assert "AKIA1234567890B3VC" not in text
        assert "outside-secret" not in text
    data = json.loads(json_out.read_text(encoding="utf-8"))
    assert data["target"] == hostile_repo_v21.name
    assert not _ABSOLUTE.match(data["target"])


def test_hostile_repo_has_lenses_and_findings_redacted(hostile_v21) -> None:
    payloads = hostile_v21.payloads
    assert hostile_v21.findings
    assert hostile_v21.graph.lens_scorecards
    for finding in hostile_v21.findings:
        raw = dataclasses.asdict(finding)
        assert payloads["secret"] not in json.dumps(raw)
        assert not _ABSOLUTE.match(str(raw.get("file") or ""))
