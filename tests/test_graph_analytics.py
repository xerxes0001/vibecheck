from __future__ import annotations

from pathlib import Path

import pytest

from vibecheck.graph.analytics import (
    compute_analytics,
    compute_degrees,
    detect_cycles,
    find_orphans,
    select_reading_order,
    trace_flow,
)
from vibecheck.graph.builder import build_edge_id, build_graph
from vibecheck.graph.models import (
    EdgeKind,
    GraphEdge,
    GraphNode,
    Layer,
    NodeKind,
    RepoGraph,
)
from vibecheck.models import Confidence, Severity

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "graph" / "simple"


def _node(
    node_id: str,
    kind: NodeKind = NodeKind.SERVICE_MODULE,
    layer: Layer = Layer.LOGIC,
    *,
    file: str = "",
    label: str = "",
    **kwargs,
) -> GraphNode:
    return GraphNode(
        id=node_id,
        kind=kind,
        layer=layer,
        label=label or file or node_id,
        file=file,
        **kwargs,
    )


def _edge(
    source: str,
    target: str,
    kind: EdgeKind,
    *,
    label: str = "",
    file: str = "",
    line: int | None = 1,
) -> GraphEdge:
    return GraphEdge(
        id=build_edge_id(source, kind, target),
        source=source,
        target=target,
        kind=kind,
        confidence=Confidence.HIGH,
        label=label,
        file=file,
        line=line,
    )


def test_cycles_use_import_edges_only_and_ignore_self_loops() -> None:
    nodes = (
        _node("file:a.py", file="a.py"),
        _node("file:b.py", file="b.py"),
        _node("file:c.py", file="c.py"),
    )
    graph = RepoGraph(
        nodes=nodes,
        edges=(
            _edge("file:a.py", "file:b.py", EdgeKind.IMPORTS),
            _edge("file:b.py", "file:a.py", EdgeKind.IMPORTS),
            _edge("file:c.py", "file:c.py", EdgeKind.IMPORTS),
            _edge("file:a.py", "file:c.py", EdgeKind.CALLS_API),
        ),
    )

    assert detect_cycles(graph) == (("file:a.py", "file:b.py"),)
    indegree, outdegree = compute_degrees(graph)
    assert indegree["file:b.py"] == 1
    assert outdegree["file:a.py"] == 2


def test_orphan_detection_applies_convention_exclusions() -> None:
    nodes = (
        _node(
            "entry:main.py",
            NodeKind.ENTRYPOINT,
            file="main.py",
        ),
        _node("file:orphan.py", file="orphan.py"),
        _node("file:src/used.py", file="src/used.py"),
        _node("file:test_x.py", file="test_x.py"),
        _node(
            "file:pages/_app.tsx",
            NodeKind.UI_PAGE,
            Layer.CLIENT,
            file="pages/_app.tsx",
        ),
        _node("file:__init__.py", file="__init__.py"),
        _node(
            "external:openai",
            NodeKind.EXTERNAL_SERVICE,
            Layer.EXTERNAL,
            label="openai",
        ),
    )
    graph = RepoGraph(
        nodes=nodes,
        edges=(
            _edge(
                "file:src/used.py",
                "external:openai",
                EdgeKind.CALLS_EXTERNAL,
            ),
        ),
    )

    assert find_orphans(graph) == ("file:orphan.py",)


def test_reading_order_is_explained_and_prioritizes_entrypoints() -> None:
    graph = build_graph(FIXTURE)
    steps = select_reading_order(graph)

    assert 1 <= len(steps) <= 8
    assert steps[0].rank == 1
    assert steps[0].node_id == "entry:app.py"
    assert steps[0].reasons
    assert all(step.file for step in steps)
    assert any("entrypoint" in step.reasons for step in steps)


@pytest.mark.parametrize(
    ("file", "exports", "expected"),
    [
        (
            "hotspots.py",
            ("_CONFIG_PATH", "_skip_reading_order", "compute_degrees", "find_orphans"),
            "compute_degrees",
        ),
        ("client.ts", ("API_URL", "Client", "connect"), "Client"),
        ("support.py", ("RANK", "__all__", "__version__", "_build"), "_build"),
        ("constants.py", ("DEFAULT", "LIMIT", "__all__"), "DEFAULT"),
        ("empty.py", ("__all__",), ""),
        ("empty.py", (), ""),
    ],
)
def test_reading_order_prefers_useful_exports(
    file: str, exports: tuple[str, ...], expected: str
) -> None:
    node = _node(f"file:{file}", file=file, exports=exports)
    (step,) = select_reading_order(RepoGraph(nodes=(node,)))
    assert step.symbol == expected


def test_reading_order_prefers_python_entrypoint_main() -> None:
    node = _node(
        "entry:app.py", NodeKind.ENTRYPOINT, file="app.py", exports=("App", "main")
    )
    (step,) = select_reading_order(RepoGraph(nodes=(node,)))
    assert step.symbol == "main"


def test_flow_traces_route_to_data_and_carries_risk() -> None:
    route = _node(
        "route:app.py:4:/api/users",
        NodeKind.API_ROUTE,
        Layer.API,
        file="app.py",
        label="/api/users",
        max_severity=Severity.FIX_SOON,
        finding_ids=("vc_route",),
        finding_counts={"fix_now": 0, "fix_soon": 1, "minor": 0},
    )
    nodes = (
        _node(
            "file:src/App.tsx",
            NodeKind.UI_COMPONENT,
            Layer.CLIENT,
            file="src/App.tsx",
        ),
        _node(
            "file:app.py",
            NodeKind.SERVICE_MODULE,
            Layer.API,
            file="app.py",
        ),
        route,
        _node("file:service.py", file="service.py"),
        _node(
            "env:OPENAI_API_KEY",
            NodeKind.ENV_VAR,
            Layer.EXTERNAL,
            label="OPENAI_API_KEY",
            env_reads=("OPENAI_API_KEY",),
        ),
        _node(
            "external:openai",
            NodeKind.EXTERNAL_SERVICE,
            Layer.EXTERNAL,
            label="openai",
        ),
        _node(
            "table:users",
            NodeKind.DATA_MODEL,
            Layer.DATA,
            label="users",
        ),
    )
    graph = RepoGraph(
        nodes=nodes,
        edges=(
            _edge(
                "file:src/App.tsx",
                route.id,
                EdgeKind.CALLS_API,
                label="GET /api/users",
                file="src/App.tsx",
            ),
            _edge(
                "file:app.py",
                route.id,
                EdgeKind.HANDLES_ROUTE,
                label="GET",
                file="app.py",
                line=4,
            ),
            _edge(
                route.id,
                route.id,
                EdgeKind.GUARDED_BY_AUTH,
                label="login_required",
                file="app.py",
                line=4,
            ),
            _edge(
                "file:app.py",
                "file:service.py",
                EdgeKind.IMPORTS,
                label="service",
                file="app.py",
            ),
            _edge(
                "file:service.py",
                "env:OPENAI_API_KEY",
                EdgeKind.READS_ENV,
                label="OPENAI_API_KEY",
                file="service.py",
            ),
            _edge(
                "file:service.py",
                "external:openai",
                EdgeKind.CALLS_EXTERNAL,
                label="openai",
                file="service.py",
            ),
            _edge(
                "file:service.py",
                "table:users",
                EdgeKind.QUERIES_TABLE,
                label="select users",
                file="service.py",
            ),
        ),
    )

    analyzed = compute_analytics(graph)
    flow = analyzed.flows[0]

    assert len(analyzed.flows) == 1
    assert flow.entry == "file:src/App.tsx"
    assert flow.exit == "table:users"
    assert flow.method == "GET"
    assert flow.path == "/api/users"
    assert flow.guarded is True
    assert flow.env_reads == ("OPENAI_API_KEY",)
    assert flow.external_services == ("openai",)
    assert flow.db_tables == ("users",)
    assert flow.risk is Severity.FIX_SOON
    assert flow.finding_ids == ("vc_route",)
    assert "app.py" in flow.risk_reason
    assert flow.steps[0] == "file:src/App.tsx"
    assert flow.steps[-1] == "table:users"


def test_compute_analytics_is_idempotent_and_updates_metrics() -> None:
    graph = build_graph(FIXTURE)
    first = compute_analytics(graph)
    second = compute_analytics(first)

    assert first == second
    assert first.metrics.node_count == len(first.nodes)
    assert first.metrics.edge_count == len(first.edges)
    assert first.metrics.flow_count == len(first.flows)
    assert first.metrics.cycle_count == len(first.metrics.cycles)
    assert first.metrics.orphan_node_ids
    assert first.reading_order
    assert first.metrics.max_fan_out >= 1


def test_trace_flow_resolves_targets_and_bounds_neighborhood() -> None:
    graph = compute_analytics(build_graph(FIXTURE))
    traced = trace_flow(graph, "db.py")

    assert traced.node is not None
    assert traced.node.file == "db.py"
    assert traced.match_count == 1
    assert any(item.node_id == "env:OPENAI_API_KEY" for item in traced.downstream)
    assert any(item.node_id == "external:openai" for item in traced.downstream)
    assert traced.env == ("OPENAI_API_KEY",)
    assert traced.external_services == ("openai",)
    assert traced.edge_ids

    route = next(
        node for node in graph.nodes if node.kind is NodeKind.API_ROUTE
    )
    by_route = trace_flow(graph, route.label)
    assert by_route.node is not None and by_route.node.id == route.id
    assert any(item.node_id == "file:src/web/App.tsx" for item in by_route.upstream)

    missing = trace_flow(graph, "not-present")
    assert missing.node is None
    assert missing.match_count == 0

    bounded = trace_flow(graph, "db.py", max_downstream=1)
    assert len(bounded.downstream) == 1
    assert bounded.truncated is True

    ids = trace_flow(graph, "file:db.py")
    assert ids.node is not None and ids.node.id == "file:db.py"
