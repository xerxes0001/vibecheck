"""Wave 1 tests for clustered Mermaid projection and line budgeting."""

from __future__ import annotations

import re

import pytest

from vibecheck.export.mermaid import (
    MERMAID_DEFAULT_MAX_LINES,
    to_mermaid,
)
from vibecheck.graph.models import (
    ClusterKind,
    ClusterSummary,
    Confidence,
    EdgeKind,
    GraphEdge,
    GraphNode,
    Layer,
    NodeKind,
    RepoGraph,
    Severity,
)


def _node(
    index: int,
    *,
    cluster: str,
    severity: Severity | None = None,
) -> GraphNode:
    return GraphNode(
        id=f"file:src/module_{index:03d}.py",
        kind=NodeKind.SERVICE_MODULE,
        layer=Layer.LOGIC,
        label=f"module {index}",
        file=f"src/module_{index:03d}.py",
        cluster=cluster,
        max_severity=severity,
    )


def _cluster(
    index: int,
    members: list[str],
    *,
    severity: Severity | None = None,
) -> ClusterSummary:
    return ClusterSummary(
        id=f"cluster:c{index:02d}",
        label=f"Cluster {index}",
        kind=ClusterKind.DIRECTORY,
        node_count=len(members),
        file_count=len(members),
        members=tuple(members),
        max_severity=severity,
    )


def _large_graph() -> RepoGraph:
    clusters: list[ClusterSummary] = []
    nodes: list[GraphNode] = []
    members_by_cluster: list[list[str]] = []
    for cluster_index in range(12):
        members = []
        for offset in range(42):
            node_index = cluster_index * 42 + offset
            if node_index >= 500:
                break
            node = _node(node_index, cluster=f"cluster:c{cluster_index:02d}")
            nodes.append(node)
            members.append(node.id)
        members_by_cluster.append(members)
        clusters.append(_cluster(cluster_index, members))
    edges: list[GraphEdge] = []
    for index in range(len(nodes) - 1):
        source = nodes[index]
        target = nodes[(index + 13) % len(nodes)]
        edges.append(
            GraphEdge(
                id=f"e:{index}",
                source=source.id,
                target=target.id,
                kind=EdgeKind.IMPORTS,
                confidence=Confidence.HIGH,
            )
        )
    return RepoGraph(
        target=".",
        nodes=tuple(nodes),
        edges=tuple(edges),
        clusters=tuple(clusters),
    )


def _two_cluster_graph() -> RepoGraph:
    first = (_node(1, cluster="cluster:a"), _node(2, cluster="cluster:a"))
    second = (_node(3, cluster="cluster:b"), _node(4, cluster="cluster:b"))
    edges = (
        GraphEdge(
            id="e:1",
            source=first[0].id,
            target=second[0].id,
            kind=EdgeKind.IMPORTS,
            confidence=Confidence.HIGH,
        ),
        GraphEdge(
            id="e:2",
            source=first[1].id,
            target=second[1].id,
            kind=EdgeKind.IMPORTS,
            confidence=Confidence.HIGH,
        ),
        GraphEdge(
            id="e:intra",
            source=first[0].id,
            target=first[1].id,
            kind=EdgeKind.IMPORTS,
            confidence=Confidence.HIGH,
        ),
    )
    return RepoGraph(
        target=".",
        nodes=(*first, *second),
        edges=edges,
        clusters=(
            _cluster(1, [node.id for node in first], severity=Severity.FIX_NOW),
            _cluster(2, [node.id for node in second]),
        ),
    )


def test_auto_clusters_large_graph_to_200_lines() -> None:
    graph = _large_graph()

    out = to_mermaid(graph)

    assert MERMAID_DEFAULT_MAX_LINES == 200
    assert len(out.splitlines()) <= 200
    assert re.search(r"^c\d{3}\[", out, flags=re.MULTILINE)
    assert "-->" in out
    assert out.count("subgraph") == 0


def test_clustered_edges_have_multiplicity_and_risk() -> None:
    out = to_mermaid(_two_cluster_graph(), detail="clustered")

    assert 'c001["' in out and 'c002["' in out
    assert re.search(r'-->\|"2 imports"\|', out)
    assert "class c001 risk_fix_now" in out


def test_explicit_overrides_preserve_full_projection() -> None:
    graph = _large_graph()

    full = to_mermaid(graph, detail="full")
    override = to_mermaid(graph, detail="clustered", max_nodes=2)

    assert len(re.findall(r"^\s*n\d{3}\[", full, flags=re.MULTILINE)) == 120
    assert len(re.findall(r"^\s*n\d{3}\[", override, flags=re.MULTILINE)) == 2


def test_detail_validation_and_low_line_budget() -> None:
    graph = _large_graph()

    with pytest.raises(ValueError):
        to_mermaid(graph, detail="invalid")

    out = to_mermaid(graph, detail="clustered", max_lines=10)

    assert len(out.splitlines()) <= 10
    assert "omitted" in out


def test_clustered_output_is_deterministic() -> None:
    graph = _large_graph()

    assert to_mermaid(graph, detail="clustered") == to_mermaid(
        graph, detail="clustered"
    )
