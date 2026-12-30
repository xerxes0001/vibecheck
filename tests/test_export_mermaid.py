"""Tests for the deterministic, sanitized Mermaid projection."""

from __future__ import annotations

import re

from vibecheck.export.mermaid import (
    MERMAID_MAX_CLUSTERS,
    MERMAID_MAX_LABEL,
    MERMAID_MAX_NODES,
    sanitize_mermaid_label,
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
    node_id: str,
    *,
    label: str | None = None,
    layer: Layer = Layer.LOGIC,
    kind: NodeKind = NodeKind.SERVICE_MODULE,
    file: str = "src/app.py",
    severity: Severity | None = None,
) -> GraphNode:
    return GraphNode(
        id=node_id,
        kind=kind,
        layer=layer,
        label=label or node_id,
        file=file,
        max_severity=severity,
    )


def _edge(source: str, target: str, *, kind: EdgeKind = EdgeKind.IMPORTS, label: str = "") -> GraphEdge:
    return GraphEdge(
        id=f"e:{source}|{kind.value}|{target}",
        source=source,
        target=target,
        kind=kind,
        confidence=Confidence.HIGH,
        label=label,
    )


def _sample_graph() -> RepoGraph:
    return RepoGraph(
        generated_at="2026-12-27T00:00:00Z",
        target=".",
        nodes=(
            _node(
                "file:web/app.tsx",
                label="App",
                layer=Layer.CLIENT,
                kind=NodeKind.UI_PAGE,
                file="web/app.tsx",
            ),
            _node(
                "route:api.py:4:/api/users",
                label="GET /api/users",
                layer=Layer.API,
                kind=NodeKind.API_ROUTE,
                file="api.py",
                severity=Severity.FIX_NOW,
            ),
            _node(
                "file:services/users.py",
                label="users service",
                file="services/users.py",
                severity=Severity.FIX_SOON,
            ),
            _node(
                "env:DATABASE_URL",
                label="DATABASE_URL",
                layer=Layer.DATA,
                kind=NodeKind.ENV_VAR,
                file="",
            ),
            _node(
                "external:stripe",
                label="Stripe",
                layer=Layer.EXTERNAL,
                kind=NodeKind.EXTERNAL_SERVICE,
                file="",
                severity=Severity.MINOR,
            ),
        ),
        edges=(
            _edge("file:web/app.tsx", "route:api.py:4:/api/users", kind=EdgeKind.CALLS_API),
            _edge("route:api.py:4:/api/users", "file:services/users.py", label="handler"),
            _edge("file:services/users.py", "env:DATABASE_URL", kind=EdgeKind.READS_ENV),
            _edge(
                "file:services/users.py",
                "external:stripe",
                kind=EdgeKind.CALLS_EXTERNAL,
                label="charge",
            ),
        ),
    )


def test_public_defaults_are_frozen_contract() -> None:
    assert MERMAID_MAX_NODES == 120
    assert MERMAID_MAX_CLUSTERS == 24
    assert MERMAID_MAX_LABEL == 48


def test_mermaid_shape_lanes_and_injection() -> None:
    out = to_mermaid(_sample_graph())
    lines = out.splitlines()

    assert lines[:2] == ["flowchart LR", "%% vibecheck schema 2.1"]
    assert "subgraph lane_client[\"Client / UI\"]" in out
    assert "subgraph lane_api[\"API & Routes\"]" in out
    assert "subgraph lane_logic[\"Logic & Services\"]" in out
    assert "subgraph lane_data[\"Data / Models\"]" in out
    assert "subgraph lane_external[\"External Services\"]" in out
    assert "click " not in out.lower()
    assert "href" not in out.lower()
    assert "javascript:" not in out.lower()
    assert "style=" not in out.lower()

    label = sanitize_mermaid_label('click n1 "javascript:alert(1)" [x] {y} (z) | # ;\n')
    assert "click " not in label.lower()
    assert "javascript:" not in label.lower()
    assert all(char not in label for char in '[]{}()|#\n"')
    assert "&quot;" in label
    assert label


def test_sanitize_escapes_markup_and_redacts_secrets() -> None:
    label = sanitize_mermaid_label(
        'A & "B" <C> AKIA1234567890B3VC and\u2028more',
        max_length=120,
    )

    assert "&amp;" in label
    assert "&quot;" in label
    assert "&lt;C&gt;" in label
    assert "AKIA1234567890B3VC" not in label
    assert "\u2028" not in label
    assert "&lt;/script&gt;" not in label
    assert sanitize_mermaid_label("") == "node"


def test_max_label_truncates_codepoints() -> None:
    label = sanitize_mermaid_label("abcdefghijklmnopqrstuvwxyz", max_length=10)
    assert label == "abcdefghi…"
    assert len(label) == 10


def test_node_and_cluster_caps_are_reported() -> None:
    base = _sample_graph()
    graph = RepoGraph(
        target=base.target,
        nodes=base.nodes,
        edges=base.edges,
        clusters=(
            ClusterSummary(id="cluster:a", label="a", kind=ClusterKind.DIRECTORY),
            ClusterSummary(id="cluster:b", label="b", kind=ClusterKind.DIRECTORY),
        ),
    )

    out = to_mermaid(graph, max_nodes=3, max_clusters=1)

    node_lines = re.findall(r"^\s*n\d{3}\[", out, flags=re.MULTILINE)
    assert len(node_lines) == 3
    assert "%% nodes omitted: 2" in out
    assert "%% clusters omitted: 1" in out
    assert "%% nodes omitted: 2\n%% clusters omitted: 1" in out


def test_output_is_deterministic_and_uses_only_safe_ids() -> None:
    graph = _sample_graph()
    first = to_mermaid(graph)
    second = to_mermaid(graph)

    assert first == second
    node_ids = set(re.findall(r"^\s*(n\d{3})\[", first, flags=re.MULTILINE))
    assert node_ids == {"n001", "n002", "n003", "n004", "n005"}
    assert "file:web/app.tsx" not in first
    assert "route:api.py" not in first


def test_edges_are_sorted_and_only_connect_selected_nodes() -> None:
    base = _sample_graph()
    graph = RepoGraph(
        target=base.target,
        nodes=base.nodes,
        edges=(
            _edge("file:services/users.py", "external:stripe", kind=EdgeKind.CALLS_EXTERNAL, label="charge"),
            _edge("file:web/app.tsx", "route:api.py:4:/api/users", kind=EdgeKind.CALLS_API),
            _edge("route:api.py:4:/api/users", "file:services/users.py", label="handler"),
        ),
    )
    out = to_mermaid(graph, max_nodes=2)
    edge_lines = [line for line in out.splitlines() if "-->" in line]

    assert edge_lines == ["n001 --> n002"]
    assert "external:stripe" not in out
