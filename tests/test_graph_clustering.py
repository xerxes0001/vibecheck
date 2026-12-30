from __future__ import annotations

from pathlib import Path

from vibecheck.graph.builder import build_edge_id, build_graph
from vibecheck.graph.clustering import (
    cluster_graph,
    cluster_id_for,
)
from vibecheck.graph.models import (
    ClusterKind,
    EdgeKind,
    GraphEdge,
    GraphNode,
    Layer,
    LensScorecard,
    LensStatus,
    NodeKind,
    RepoGraph,
)
from vibecheck.graph.overlay import apply_findings, apply_lens_scorecards
from vibecheck.models import Confidence, Finding, Severity

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "graph" / "simple"


def _node(
    node_id: str,
    kind: NodeKind,
    layer: Layer,
    file: str = "",
    label: str = "",
) -> GraphNode:
    return GraphNode(
        id=node_id,
        kind=kind,
        layer=layer,
        label=label or file or node_id,
        file=file,
    )


def _edge(source: str, target: str, kind: EdgeKind) -> GraphEdge:
    return GraphEdge(
        id=build_edge_id(source, kind, target),
        source=source,
        target=target,
        kind=kind,
        confidence=Confidence.HIGH,
    )


def _sample_graph() -> RepoGraph:
    return RepoGraph(
        nodes=(
            _node(
                "file:src/app/App.tsx",
                NodeKind.UI_COMPONENT,
                Layer.CLIENT,
                file="src/app/App.tsx",
            ),
            _node(
                "file:src/app/api.ts",
                NodeKind.SERVICE_MODULE,
                Layer.CLIENT,
                file="src/app/api.ts",
            ),
            _node(
                "file:src/root.py",
                NodeKind.SERVICE_MODULE,
                Layer.LOGIC,
                file="src/root.py",
            ),
            _node(
                "file:src/lib/util.py",
                NodeKind.SERVICE_MODULE,
                Layer.LOGIC,
                file="src/lib/util.py",
            ),
            _node(
                "external:openai",
                NodeKind.EXTERNAL_SERVICE,
                Layer.EXTERNAL,
                label="openai",
            ),
        ),
        edges=(
            _edge("file:src/app/App.tsx", "file:src/app/api.ts", EdgeKind.IMPORTS),
            _edge("file:src/app/App.tsx", "file:src/lib/util.py", EdgeKind.IMPORTS),
            _edge("external:openai", "external:openai", EdgeKind.CALLS_EXTERNAL),
            _edge(
                "file:src/lib/util.py",
                "external:openai",
                EdgeKind.CALLS_EXTERNAL,
            ),
        ),
    )


def test_cluster_rollups_counts_and_representative() -> None:
    clusters = cluster_graph(_sample_graph())
    by_id = {cluster.id: cluster for cluster in clusters}

    assert set(by_id) == {
        "cluster:src/app",
        "cluster:src",
        "cluster:external",
    }
    assert by_id["cluster:src/app"].kind is ClusterKind.DIRECTORY
    assert by_id["cluster:src/app"].members == (
        "file:src/app/App.tsx",
        "file:src/app/api.ts",
    )
    assert by_id["cluster:src/app"].internal_edge_count == 1
    assert by_id["cluster:src/app"].cross_edge_count == 1
    assert by_id["cluster:src/app"].representative == "file:src/app/App.tsx"
    assert by_id["cluster:src"].members == (
        "file:src/lib/util.py",
        "file:src/root.py",
    )
    assert by_id["cluster:src"].cross_edge_count == 2
    assert by_id["cluster:external"].kind is ClusterKind.LAYER
    assert by_id["cluster:external"].internal_edge_count == 1
    assert by_id["cluster:external"].cross_edge_count == 1


def test_cluster_cap_merges_smallest_groups_into_other() -> None:
    clusters = cluster_graph(_sample_graph(), max_clusters=2)

    assert len(clusters) <= 2
    assert sum(cluster.node_count for cluster in clusters) == 5
    other = next(cluster for cluster in clusters if cluster.id == "cluster:other")
    assert other.kind is ClusterKind.OTHER
    assert other.label == "Other"
    assert tuple(cluster.id for cluster in clusters) == tuple(
        sorted(
            (cluster.id for cluster in clusters),
            key=lambda cluster_id: (
                {
                    ClusterKind.DIRECTORY: 0,
                    ClusterKind.LAYER: 1,
                    ClusterKind.OTHER: 2,
                }[next(c.kind for c in clusters if c.id == cluster_id)],
                cluster_id,
            ),
        )
    )


def test_cluster_id_for_handles_root_and_external_nodes() -> None:
    assert cluster_id_for("app.py", NodeKind.SERVICE_MODULE) == "cluster:root"
    assert cluster_id_for("src/root.py", NodeKind.SERVICE_MODULE) == "cluster:src"
    assert cluster_id_for("src/app/App.tsx", NodeKind.UI_COMPONENT) == "cluster:src/app"
    assert cluster_id_for("", NodeKind.EXTERNAL_SERVICE) == "cluster:external"


def test_builder_assigns_every_node_to_an_existing_cluster() -> None:
    graph = build_graph(FIXTURE)
    cluster_ids = {cluster.id for cluster in graph.clusters}

    assert graph.clusters
    assert all(node.cluster in cluster_ids for node in graph.nodes)
    assert graph.metrics.cluster_count == len(graph.clusters)


def _finding(path: str, line: int, severity: Severity) -> Finding:
    return Finding(
        tool="vibecheck",
        rule="test-rule",
        canonical_rule_id=f"vibecheck.test.{severity.value}",
        title="Test finding",
        severity=severity,
        confidence=Confidence.HIGH,
        file=path,
        line=line,
        snippet="unsafe()",
    )


def test_finding_overlay_updates_nodes_clusters_and_flows() -> None:
    finding = _finding("src/app/App.tsx", 10, Severity.FIX_NOW)
    overlaid = apply_findings(_sample_graph(), (finding,))
    node = next(
        node for node in overlaid.nodes if node.id == "file:src/app/App.tsx"
    )
    cluster = next(
        cluster for cluster in overlaid.clusters if cluster.id == "cluster:src/app"
    )

    assert node.max_severity is Severity.FIX_NOW
    assert node.finding_counts["fix_now"] == 1
    assert node.finding_ids == (finding.id,)
    assert cluster.finding_counts["fix_now"] == 1
    assert cluster.max_severity is Severity.FIX_NOW

    repeated = apply_findings(overlaid, (finding,))
    repeated_node = next(
        node for node in repeated.nodes if node.id == "file:src/app/App.tsx"
    )
    assert repeated_node.finding_counts["fix_now"] == 1
    assert repeated_node.finding_ids == (finding.id,)

    unknown = apply_findings(
        _sample_graph(),
        (_finding("not-in-graph.py", 1, Severity.FIX_SOON),),
    )
    assert all(node.max_severity is None for node in unknown.nodes)

    graph = build_graph(FIXTURE)
    flow = graph.flows[0]
    flow_finding = _finding("db.py", 7, Severity.FIX_NOW)
    updated = apply_findings(graph, (flow_finding,))
    updated_flow = updated.flows[0]

    assert updated_flow.risk is Severity.FIX_NOW
    assert updated_flow.finding_ids == (flow_finding.id,)
    assert "db.py" in updated_flow.risk_reason
    assert flow.id == updated_flow.id


def test_lens_scorecards_are_replaced_in_given_order() -> None:
    scores = (
        LensScorecard(
            lens="ops",
            title="Ops",
            status=LensStatus.WARN,
            score=90,
        ),
        LensScorecard(
            lens="architecture",
            title="Architecture",
            status=LensStatus.PASS,
            score=100,
        ),
    )

    updated = apply_lens_scorecards(_sample_graph(), scores)

    assert updated.lens_scorecards == scores
