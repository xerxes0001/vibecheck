"""Schema, budget, redaction, and behavior tests for the v2.1 MCP graph tools."""

from __future__ import annotations

import json
import sys
import types
from pathlib import Path

import pytest

from vibecheck.graph import (
    GraphNode,
    Layer,
    NodeKind,
    RepoGraph,
    build_graph,
)
from vibecheck.mcp_tools import call_tool, list_tools
from vibecheck.models import (
    DeployReadiness,
    DeployState,
    Finding,
    ScanSummary,
    Severity,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "map_cli"
SAMPLE = FIXTURES / "sample-app"


class FakeGraphServices:
    """Installs minimal ``vibecheck.graph.service`` and lens doubles."""

    def __init__(
        self,
        monkeypatch: pytest.MonkeyPatch,
        *,
        graph: RepoGraph | None = None,
        findings: tuple[Finding, ...] = (),
    ) -> None:
        self.monkeypatch = monkeypatch
        self.graph = graph
        self.findings = findings
        self.bundle_calls: list[dict] = []
        self.lens_calls: list[tuple[str, ...]] = []

    def install(self) -> FakeGraphServices:
        service = types.ModuleType("vibecheck.graph.service")

        def build_map_bundle(
            target, *, config=None, overrides=None, lens_selection=("all",)
        ):
            self.bundle_calls.append(
                {
                    "target": Path(target),
                    "config": config,
                    "lens_selection": tuple(lens_selection),
                }
            )
            graph = self.graph
            if graph is None:
                graph = build_graph(Path(target), config=config)
            return types.SimpleNamespace(
                graph=graph,
                findings=self.findings,
                lens_results=(),
                scan_summary=ScanSummary(),
                readiness=DeployReadiness(
                    state=DeployState.READY_TO_SHIP, label="READY TO SHIP"
                ),
                detail="auto",
            )

        service.build_map_bundle = build_map_bundle
        self.monkeypatch.setitem(sys.modules, "vibecheck.graph.service", service)

        lenses = types.ModuleType("vibecheck.lenses")

        class LensSelectionError(ValueError):
            pass

        known = ("architecture", "boundaries", "ops", "reliability")

        def parse_lens_selection(values):
            self.lens_calls.append(tuple(values))
            selected: list[str] = []
            for raw in values:
                for chunk in str(raw).split(","):
                    name = chunk.strip()
                    if not name:
                        continue
                    if name == "all":
                        selected.extend(known)
                    elif name in known:
                        selected.append(name)
                    else:
                        raise LensSelectionError(f"unknown lens: {name}")
            return tuple(dict.fromkeys(sorted(selected)))

        lenses.LensSelectionError = LensSelectionError
        lenses.parse_lens_selection = parse_lens_selection
        self.monkeypatch.setitem(sys.modules, "vibecheck.lenses", lenses)
        return self


@pytest.fixture
def graph_services(monkeypatch: pytest.MonkeyPatch) -> FakeGraphServices:
    return FakeGraphServices(monkeypatch).install()


def _snapshot(root: Path) -> dict[str, tuple[int, int]]:
    return {
        str(path.relative_to(root)): (path.stat().st_size, path.stat().st_mtime_ns)
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def _finding() -> Finding:
    return Finding(
        id="lens-finding-1",
        tool="vibecheck",
        rule="client-direct-db-import",
        canonical_rule_id="vibecheck.lens.boundaries.client-direct-db-import",
        title="Client talks to the database",
        severity=Severity.FIX_NOW,
        file="src/web/api.ts",
        line=1,
    )


def _success(result: dict) -> dict:
    assert result["isError"] is False, result["content"]
    structured = result["structuredContent"]
    assert json.loads(result["content"][0]["text"]) == structured
    return structured


def test_tool_list_appends_exact_graph_tool_schemas():
    tools = list_tools()
    names = [tool["name"] for tool in tools]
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
    by_name = {tool["name"]: tool for tool in tools}

    map_tool = by_name["vibecheck_map"]
    assert map_tool["description"]
    schema = map_tool["inputSchema"]
    assert schema["type"] == "object"
    assert schema["required"] == ["path"]
    assert schema["additionalProperties"] is False
    assert set(schema["properties"]) == {
        "path",
        "offline",
        "detail",
        "max_nodes",
        "lens",
    }
    assert schema["properties"]["path"]["type"] == "string"
    assert schema["properties"]["path"]["minLength"] == 1
    assert schema["properties"]["offline"]["type"] == "boolean"
    assert schema["properties"]["offline"]["default"] is True
    assert schema["properties"]["detail"]["enum"] == ["auto", "clustered", "full"]
    assert schema["properties"]["detail"]["default"] == "clustered"
    assert schema["properties"]["max_nodes"]["type"] == "integer"
    assert schema["properties"]["max_nodes"]["minimum"] == 1
    assert schema["properties"]["max_nodes"]["maximum"] == 500
    assert schema["properties"]["max_nodes"]["default"] == 60
    assert schema["properties"]["lens"]["type"] == ["string", "null"]
    assert schema["properties"]["lens"]["enum"] == [
        None,
        "reliability",
        "boundaries",
        "architecture",
        "ops",
        "all",
    ]
    assert schema["properties"]["lens"]["default"] is None

    trace_tool = by_name["vibecheck_trace_flow"]
    assert trace_tool["description"]
    trace_schema = trace_tool["inputSchema"]
    assert trace_schema["type"] == "object"
    assert trace_schema["required"] == ["path", "target"]
    assert trace_schema["additionalProperties"] is False
    assert set(trace_schema["properties"]) == {"path", "target", "offline"}
    assert trace_schema["properties"]["target"]["minLength"] == 1
    assert trace_schema["properties"]["offline"]["default"] is True


def test_map_tool_budget_truncation_and_schema(graph_services: FakeGraphServices):
    before = _snapshot(SAMPLE)
    result = call_tool("vibecheck_map", {"path": str(SAMPLE), "max_nodes": 3})
    data = _success(result)

    assert data["schema_version"] == "2.1"
    assert data["detail"] == "clustered"
    assert len(data["nodes"]) == 3
    assert data["node_count"] == 9
    assert data["truncated"] is True
    assert data["truncation"] == {
        "shown": 3,
        "total": 9,
        "max_nodes": 3,
        "omitted_nodes": 6,
    }
    shown_ids = {node["id"] for node in data["nodes"]}
    assert len(shown_ids) == 3
    assert all(
        edge["source"] in shown_ids and edge["target"] in shown_ids
        for edge in data["edges"]
    )
    assert data["edge_count"] == 7
    assert data["flow_count"] == 1
    assert len(data["clusters"]) <= 40
    assert len(data["flows"]) <= 20
    assert len(data["reading_order"]) <= 8
    assert data["incomplete"] is False
    assert before == _snapshot(SAMPLE)


def test_map_tool_detail_auto_resolves_by_node_count(
    graph_services: FakeGraphServices,
):
    data = _success(
        call_tool(
            "vibecheck_map",
            {"path": str(SAMPLE), "detail": "auto", "max_nodes": 60},
        )
    )
    assert data["detail"] == "full"
    assert data["truncated"] is False
    assert data["truncation"]["omitted_nodes"] == 0

    data = _success(
        call_tool(
            "vibecheck_map",
            {"path": str(SAMPLE), "detail": "auto", "max_nodes": 3},
        )
    )
    assert data["detail"] == "clustered"


def test_map_tool_lens_null_vs_all(graph_services: FakeGraphServices):
    _success(call_tool("vibecheck_map", {"path": str(SAMPLE)}))
    assert graph_services.bundle_calls[-1]["lens_selection"] == ()
    assert graph_services.lens_calls == []

    _success(call_tool("vibecheck_map", {"path": str(SAMPLE), "lens": "all"}))
    assert graph_services.bundle_calls[-1]["lens_selection"] == (
        "architecture",
        "boundaries",
        "ops",
        "reliability",
    )

    _success(call_tool("vibecheck_map", {"path": str(SAMPLE), "lens": "ops"}))
    assert graph_services.bundle_calls[-1]["lens_selection"] == ("ops",)


def test_map_tool_serializes_lens_scorecards_and_findings(
    monkeypatch: pytest.MonkeyPatch,
):
    graph = build_graph(SAMPLE)
    graph = graph.__class__(
        schema_version=graph.schema_version,
        generated_at=graph.generated_at,
        target=graph.target,
        nodes=graph.nodes,
        edges=graph.edges,
        flows=graph.flows,
        reading_order=graph.reading_order,
        clusters=graph.clusters,
        metrics=graph.metrics,
        incomplete=graph.incomplete,
    )
    services = FakeGraphServices(monkeypatch, graph=graph, findings=(_finding(),))
    services.install()
    data = _success(
        call_tool("vibecheck_map", {"path": str(SAMPLE), "lens": "boundaries"})
    )
    assert data["findings"][0]["canonical_rule_id"] == (
        "vibecheck.lens.boundaries.client-direct-db-import"
    )
    assert data["findings"][0]["severity"] == "fix_now"


def test_map_tool_redacts_secrets(monkeypatch: pytest.MonkeyPatch):
    token = "AKIA" + "ABCDEFGHIJKLMNOP"
    node = GraphNode(
        id="file:app.py",
        kind=NodeKind.SERVICE_MODULE,
        layer=Layer.LOGIC,
        label=f"app {token}",
        file="app.py",
        role_summary=f"PASSWORD={token}",
    )
    graph = RepoGraph(nodes=(node,))
    graph = graph.__class__(
        schema_version=graph.schema_version,
        generated_at=graph.generated_at,
        target="app",
        nodes=(node,),
        edges=(),
        flows=(),
        reading_order=(),
        clusters=(),
        metrics=graph.metrics,
        incomplete=False,
    )
    FakeGraphServices(monkeypatch, graph=graph).install()
    result = call_tool("vibecheck_map", {"path": str(SAMPLE)})
    data = _success(result)
    serialized = result["content"][0]["text"]
    assert token not in serialized
    assert token not in json.dumps(data)
    assert data["nodes"][0]["label"] != node.label


def test_map_tool_enforces_32k_budget(monkeypatch: pytest.MonkeyPatch):
    nodes = tuple(
        GraphNode(
            id=f"file:module_{index:03d}.py",
            kind=NodeKind.SERVICE_MODULE,
            layer=Layer.LOGIC,
            label=f"module {index}",
            file=f"module_{index:03d}.py",
            role_summary="x" * 400,
        )
        for index in range(120)
    )
    graph = RepoGraph(nodes=nodes)
    graph = graph.__class__(
        schema_version=graph.schema_version,
        generated_at=graph.generated_at,
        target="big",
        nodes=nodes,
        edges=(),
        flows=(),
        reading_order=(),
        clusters=(),
        metrics=graph.metrics,
        incomplete=False,
    )
    FakeGraphServices(monkeypatch, graph=graph).install()
    result = call_tool(
        "vibecheck_map", {"path": str(SAMPLE), "max_nodes": 500, "detail": "full"}
    )
    data = _success(result)
    serialized = json.dumps(
        data, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    assert len(serialized) <= 32_000
    assert data["truncated"] is True
    assert data["node_count"] == 120
    assert data["truncation"]["shown"] == len(data["nodes"])
    assert data["truncation"]["omitted_nodes"] > 0


def test_map_tool_trims_large_metrics_warnings_within_budget(
    monkeypatch: pytest.MonkeyPatch,
):
    from vibecheck.graph.models import GraphMetrics

    nodes = tuple(
        GraphNode(
            id=f"file:module_{index:03d}.py",
            kind=NodeKind.SERVICE_MODULE,
            layer=Layer.LOGIC,
            label=f"module {index}",
            file=f"module_{index:03d}.py",
        )
        for index in range(20)
    )
    metrics = GraphMetrics(
        node_count=len(nodes),
        warnings=tuple(
            f"skipped file over the size limit: src/path_{index:03d}.py "
            + "x" * 90
            for index in range(600)
        ),
    )
    graph = RepoGraph(
        schema_version="2.1",
        generated_at="2026-01-01T00:00:00Z",
        target="big-warnings",
        nodes=nodes,
        edges=(),
        flows=(),
        reading_order=(),
        clusters=(),
        metrics=metrics,
        incomplete=True,
    )
    FakeGraphServices(monkeypatch, graph=graph).install()
    result = call_tool(
        "vibecheck_map",
        {"path": str(SAMPLE), "max_nodes": 60, "detail": "full"},
    )
    data = _success(result)
    serialized = json.dumps(
        data, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )

    assert len(serialized) <= 32_000
    assert data["truncated"] is True
    assert len(data["metrics"]["warnings"]) < 600
    assert len(data["nodes"]) == 20


def test_trim_map_payload_keeps_metrics_reading_order_and_scorecards_bounded():
    from vibecheck.mcp_tools import _serialized_size, _trim_map_payload

    payload = {
        "schema_version": "2.1",
        "target": "big",
        "truncated": False,
        "truncation": {
            "shown": 1,
            "total": 1,
            "max_nodes": 60,
            "omitted_nodes": 0,
        },
        "nodes": [{"id": "file:a.py"}],
        "edges": [],
        "clusters": [],
        "flows": [],
        "findings": [],
        "reading_order": [
            {
                "rank": index,
                "node_id": f"file:module_{index}.py",
                "reasons": ["x" * 120],
            }
            for index in range(50)
        ],
        "lens_scorecards": [
            {
                "lens": f"lens-{index}",
                "rationale": "x" * 120,
            }
            for index in range(50)
        ],
        "metrics": {
            "warnings": ["w" * 120 for _ in range(600)],
            "cycles": [["file:a.py", "file:b.py"] for _ in range(50)],
        },
        "incomplete": False,
    }
    assert _serialized_size(payload) > 32_000

    result = _trim_map_payload(payload, budget=2_000)

    assert _serialized_size(result) <= 2_000
    assert result["truncated"] is True
    assert len(result["metrics"]["warnings"]) <= 10
    assert len(result["metrics"]["cycles"]) <= 5


def test_map_tool_rejects_invalid_arguments(graph_services: FakeGraphServices):
    for arguments in (
        {"path": str(SAMPLE), "max_nodes": 0},
        {"path": str(SAMPLE), "max_nodes": 501},
        {"path": str(SAMPLE), "detail": "everything"},
        {"path": str(SAMPLE), "lens": "bogus"},
        {"path": ""},
        {"path": str(SAMPLE), "unexpected": True},
        {},
    ):
        result = call_tool("vibecheck_map", arguments)
        assert result["isError"] is True, arguments
    assert call_tool("vibecheck_map", {"path": str(SAMPLE / "missing")})[
        "isError"
    ] is True


def test_map_tool_reports_service_unavailable(
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setitem(sys.modules, "vibecheck.graph.service", None)
    result = call_tool("vibecheck_map", {"path": str(SAMPLE)})
    assert result["isError"] is True
    assert "not available" in result["content"][0]["text"]


def test_trace_tool_resolves_file_and_node_and_route(
    graph_services: FakeGraphServices,
):
    before = _snapshot(SAMPLE)
    result = call_tool(
        "vibecheck_trace_flow", {"path": str(SAMPLE), "target": "app.py"}
    )
    data = _success(result)
    assert data["schema_version"] == "2.1"
    assert data["target"]["file"] == "app.py"
    assert data["target"]["node_id"] == "entry:app.py"
    assert data["target"]["query"] == "app.py"
    assert data["matches"] >= 1
    assert data["env"] == ["OPENAI_API_KEY"]
    assert data["external_services"] == ["openai"]
    assert isinstance(data["edges"], list)
    for neighbor in data["upstream"] + data["downstream"]:
        assert set(neighbor) == {"node_id", "depth", "via_kind"}
    assert data["truncated"] is False
    assert data["incomplete"] is False
    assert before == _snapshot(SAMPLE)

    by_node_id = _success(
        call_tool(
            "vibecheck_trace_flow",
            {"path": str(SAMPLE), "target": "route:app.py:13:/api/users"},
        )
    )
    assert by_node_id["target"]["kind"] == "api_route"

    by_route = _success(
        call_tool(
            "vibecheck_trace_flow",
            {"path": str(SAMPLE), "target": "/api/users"},
        )
    )
    assert by_route["target"]["kind"] == "api_route"
    assert by_route["matches"] == 1

    assert data["flows"]


def test_trace_tool_unknown_target_returns_empty_success(
    graph_services: FakeGraphServices,
):
    result = call_tool(
        "vibecheck_trace_flow",
        {"path": str(SAMPLE), "target": "definitely-not-a-node"},
    )
    data = _success(result)
    assert data["target"] is None
    assert data["matches"] == 0
    for key in (
        "upstream",
        "downstream",
        "flows",
        "edges",
        "env",
        "external_services",
        "db_tables",
        "findings",
    ):
        assert data[key] == []


def test_trace_tool_includes_relevant_findings(
    monkeypatch: pytest.MonkeyPatch,
):
    graph = build_graph(SAMPLE)
    services = FakeGraphServices(monkeypatch, graph=graph, findings=(_finding(),))
    services.install()
    data = _success(
        call_tool(
            "vibecheck_trace_flow",
            {"path": str(SAMPLE), "target": "src/web/api.ts"},
        )
    )
    assert data["findings"]
    assert data["findings"][0]["id"] == "lens-finding-1"


def test_trace_tool_redacts_and_validates(monkeypatch: pytest.MonkeyPatch):
    token = "AKIA" + "ABCDEFGHIJKLMNOP"
    node = GraphNode(
        id="file:app.py",
        kind=NodeKind.SERVICE_MODULE,
        layer=Layer.LOGIC,
        label=f"app {token}",
        file="app.py",
        role_summary=f"token={token}",
    )
    graph = RepoGraph(nodes=(node,))
    FakeGraphServices(monkeypatch, graph=graph).install()
    result = call_tool(
        "vibecheck_trace_flow", {"path": str(SAMPLE), "target": "app.py"}
    )
    data = _success(result)
    assert token not in result["content"][0]["text"]
    assert token not in json.dumps(data)

    for arguments in (
        {"path": str(SAMPLE)},
        {"path": str(SAMPLE), "target": ""},
        {"path": str(SAMPLE), "target": "app.py", "unexpected": True},
    ):
        result = call_tool("vibecheck_trace_flow", arguments)
        assert result["isError"] is True, arguments
