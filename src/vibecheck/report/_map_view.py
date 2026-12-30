"""View models, truncation, and selection logic for the architecture map."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Final

from vibecheck.graph.models import (
    EDGE_KIND_ORDER,
    LAYER_ORDER,
    ClusterSummary,
    GraphEdge,
    GraphNode,
    Layer,
    RepoGraph,
    RequestFlow,
)
from vibecheck.models import Finding, Severity, model_to_dict
from vibecheck.redaction import redact_payload, redact_text
from vibecheck.report._assets import escape_attr

MAP_DETAIL_AUTO_NODES: Final[int] = 40
HTML_MAX_NODES: Final[int] = 250
HTML_MAX_CLUSTERS: Final[int] = 60
HTML_MAX_EDGES: Final[int] = 600
HTML_MAX_FLOWS: Final[int] = 24
HTML_MAX_FINDINGS_PER_NODE: Final[int] = 8

_RISK_RANK: Final[dict[Severity, int]] = {
    Severity.FIX_NOW: 0,
    Severity.FIX_SOON: 1,
    Severity.MINOR: 2,
}


@dataclass(frozen=True)
class _ViewNode:
    node_id: str
    kind: str
    layer: Layer
    label: str
    file: str
    risk: str
    cluster: str
    cluster_id: str = ""
    count: int = 0


@dataclass(frozen=True)
class _ViewEdge:
    edge_id: str
    source: str
    target: str
    kind: str
    confidence: str
    label: str = ""


def _safe_text(value: object) -> str:
    return redact_text(str(value))


def _e(value: object) -> str:
    return escape_attr(_safe_text(value))


def _risk_value(severity: Severity | None) -> str:
    return severity.value if severity is not None else "none"


def _risk_rank(severity: Severity | None) -> int:
    if severity is None:
        return 3
    return _RISK_RANK.get(severity, 3)


def _node_degree(graph: RepoGraph) -> Counter[str]:
    degree: Counter[str] = Counter()
    for edge in graph.edges:
        degree[edge.source] += 1
        if edge.target != edge.source:
            degree[edge.target] += 1
    return degree


def _select_nodes(graph: RepoGraph) -> tuple[GraphNode, ...]:
    degree = _node_degree(graph)
    ranked = sorted(
        graph.nodes,
        key=lambda node: (
            _risk_rank(node.max_severity),
            -degree[node.id],
            LAYER_ORDER.get(node.layer, len(LAYER_ORDER)),
            node.id,
        ),
    )
    return tuple(
        sorted(
            ranked[:HTML_MAX_NODES],
            key=lambda node: (LAYER_ORDER.get(node.layer, len(LAYER_ORDER)), node.id),
        )
    )


def _select_clusters(graph: RepoGraph) -> tuple[ClusterSummary, ...]:
    ranked = sorted(
        graph.clusters,
        key=lambda cluster: (
            _risk_rank(cluster.max_severity),
            -cluster.node_count,
            cluster.id,
        ),
    )
    return tuple(sorted(ranked[:HTML_MAX_CLUSTERS], key=lambda cluster: cluster.id))


def _select_edges(
    graph: RepoGraph, selected_ids: set[str]
) -> tuple[GraphEdge, ...]:
    edges = [
        edge
        for edge in graph.edges
        if edge.source in selected_ids and edge.target in selected_ids
    ]
    edges.sort(
        key=lambda edge: (
            edge.source,
            EDGE_KIND_ORDER.get(edge.kind, len(EDGE_KIND_ORDER)),
            edge.target,
            edge.id,
        )
    )
    return tuple(edges[:HTML_MAX_EDGES])


def _select_flows(graph: RepoGraph) -> tuple[RequestFlow, ...]:
    flows = sorted(
        graph.flows,
        key=lambda flow: (flow.entry, flow.exit, flow.method, flow.path, flow.id),
    )
    return tuple(flows[:HTML_MAX_FLOWS])


def _normal_path(value: str | None) -> str:
    return (value or "").replace("\\", "/").lstrip("./")


def _severity_from_text(value: object) -> Severity | None:
    try:
        return Severity(str(value))
    except ValueError:
        return None


def _select_findings(
    selected_nodes: tuple[GraphNode, ...],
    findings: tuple[Finding, ...],
) -> tuple[list[dict[str, object]], bool]:
    serialized = [
        redact_payload(model_to_dict(finding)) for finding in findings
    ]
    clean = [item for item in serialized if isinstance(item, dict)]
    by_id = {str(item.get("id", "")): item for item in clean}
    by_file: dict[str, list[dict[str, object]]] = {}
    for item in clean:
        file_name = _normal_path(str(item.get("file") or ""))
        if file_name:
            by_file.setdefault(file_name, []).append(item)

    chosen: list[dict[str, object]] = []
    seen: set[str] = set()
    truncated = False
    for node in selected_nodes:
        candidates: list[dict[str, object]] = []
        for finding_id in node.finding_ids:
            item = by_id.get(finding_id)
            if item is not None:
                candidates.append(item)
        node_file = _normal_path(node.file)
        if node_file:
            candidates.extend(by_file.get(node_file, ()))
        unique: dict[str, dict[str, object]] = {}
        for item in candidates:
            finding_id = str(item.get("id", ""))
            unique.setdefault(finding_id, item)
        ordered = sorted(
            unique.values(),
            key=lambda item: (
                _risk_rank(_severity_from_text(item.get("severity"))),
                str(item.get("id", "")),
            ),
        )
        if len(ordered) > HTML_MAX_FINDINGS_PER_NODE:
            truncated = True
        for item in ordered[:HTML_MAX_FINDINGS_PER_NODE]:
            finding_id = str(item.get("id", ""))
            if finding_id not in seen:
                seen.add(finding_id)
                chosen.append(item)
    return chosen, truncated


def _aggregate_cluster_edges(
    edges: tuple[GraphEdge, ...],
    node_to_cluster: dict[str, str],
) -> list[dict[str, str]]:
    aggregated: dict[str, dict[str, str]] = {}
    for edge in edges:
        source = node_to_cluster.get(edge.source)
        target = node_to_cluster.get(edge.target)
        if not source or not target or source == target:
            continue
        edge_id = f"cluster-edge:{source}|{edge.kind.value}|{target}"
        aggregated.setdefault(
            edge_id,
            {
                "edge_id": edge_id,
                "source": source,
                "target": target,
                "kind": edge.kind.value,
                "confidence": edge.confidence.value,
            },
        )
    return [aggregated[key] for key in sorted(aggregated)]


def _display_nodes(
    *,
    detail_effective: str,
    selected_nodes: tuple[GraphNode, ...],
    selected_clusters: tuple[ClusterSummary, ...],
) -> tuple[tuple[_ViewNode, ...], dict[str, str]]:
    if detail_effective == "full":
        nodes = tuple(
            _ViewNode(
                node_id=node.id,
                kind=node.kind.value,
                layer=node.layer,
                label=node.label,
                file=node.file,
                risk=_risk_value(node.max_severity),
                cluster=node.cluster,
            )
            for node in selected_nodes
        )
        return nodes, {
            node.id: node.cluster or "cluster:other" for node in selected_nodes
        }

    node_lookup = {node.id: node for node in selected_nodes}
    clusters = selected_clusters
    if not clusters and selected_nodes:
        clusters = (
            ClusterSummary(
                id="cluster:other",
                label="Other",
                node_count=len(selected_nodes),
                members=tuple(node.id for node in selected_nodes),
            ),
        )

    display: list[_ViewNode] = []
    node_to_cluster: dict[str, str] = {}
    for cluster in clusters:
        members = [
            node_lookup[item]
            for item in cluster.members
            if item in node_lookup
        ]
        if not members and cluster.representative in node_lookup:
            members = [node_lookup[cluster.representative]]
        layer_counts = Counter(node.layer for node in members)
        layer = (
            min(
                layer_counts,
                key=lambda item: (
                    -layer_counts[item],
                    LAYER_ORDER.get(item, 99),
                ),
            )
            if layer_counts
            else Layer.LOGIC
        )
        for node in members:
            node_to_cluster[node.id] = cluster.id
        display.append(
            _ViewNode(
                node_id=cluster.id,
                kind="cluster",
                layer=layer,
                label=cluster.label,
                file=f"{cluster.file_count or len(members)} file(s)",
                risk=_risk_value(cluster.max_severity),
                cluster=cluster.id,
                cluster_id=cluster.id,
                count=cluster.node_count,
            )
        )
    return tuple(display), node_to_cluster


def _lane_positions(
    lanes: dict[str, list[_ViewNode]],
) -> tuple[dict[str, tuple[int, int]], int]:
    positions: dict[str, tuple[int, int]] = {}
    row_counts: dict[str, int] = {}
    for label in ("client", "api", "logic", "data", "external", "infra"):
        lane_nodes = lanes.get(label, [])
        row_counts[label] = len(lane_nodes)
        lane_index = list(LAYER_ORDER).index(Layer(label))
        x = 26 + lane_index * 235
        for row, node in enumerate(lane_nodes):
            y = 78 + row * 68
            positions[node.node_id] = (x, y)
    height = max(460, 126 + max(row_counts.values(), default=0) * 68)
    return positions, height
