"""Deterministic, sanitized Mermaid flowchart export for a ``RepoGraph``."""

from __future__ import annotations

import re
import unicodedata
from collections import Counter
from typing import Final

from vibecheck.graph.models import (
    EDGE_KIND_ORDER,
    LAYER_ORDER,
    ClusterSummary,
    EdgeKind,
    GraphEdge,
    GraphNode,
    Layer,
    NodeKind,
    RepoGraph,
)
from vibecheck.models import Severity
from vibecheck.redaction import redact_text

MERMAID_MAX_NODES: Final[int] = 120
MERMAID_MAX_CLUSTERS: Final[int] = 24
MERMAID_MAX_LABEL: Final[int] = 48
MERMAID_DEFAULT_MAX_LINES: Final[int] = 200

_LANE_LABELS: Final[dict[Layer, str]] = {
    Layer.CLIENT: "Client / UI", Layer.API: "API & Routes",
    Layer.LOGIC: "Logic & Services", Layer.DATA: "Data / Models",
    Layer.EXTERNAL: "External Services", Layer.INFRA: "Infrastructure",
}

_RISK_CLASSES: Final[dict[Severity, str]] = {
    Severity.FIX_NOW: "risk_fix_now", Severity.FIX_SOON: "risk_fix_soon",
    Severity.MINOR: "risk_minor",
}
_RISK_RANK: Final[dict[Severity, int]] = {
    Severity.FIX_NOW: 0, Severity.FIX_SOON: 1, Severity.MINOR: 2,
}

_CLASS_DEFS: Final[tuple[str, ...]] = (
    "classDef risk_fix_now fill:#fdecea,stroke:#b42318,color:#7a160f,stroke-width:2px",
    "classDef risk_fix_soon fill:#fff5e0,stroke:#9a5b06,color:#6b3e00,stroke-width:2px",
    "classDef risk_minor fill:#eef4ff,stroke:#2154d6,color:#173a8f,stroke-width:1px",
)


_INJECTION_WORDS = re.compile(
    r"(?i)(?:javascript|vbscript)\s*:|\b(?:click|href|call)\b|style\s*="
)
_BRACKETS = str.maketrans({"[": "-", "]": "-", "{": "-", "}": "-", "(": "-", ")": "-"})
_ALLOWED_LABEL = re.compile(r"[^A-Za-z0-9 _.,:/&<>\"-]+")


def sanitize_mermaid_label(text: str, *, max_length: int = MERMAID_MAX_LABEL) -> str:
    """Return a quote/bracket-safe Mermaid label with no directive tokens."""
    cleaned = "".join(
        " " if unicodedata.category(char) == "Cc" or char in {"\u2028", "\u2029"} else char
        for char in redact_text(str(text))
    )
    value = re.sub(r"\s+", " ", cleaned)
    value = _INJECTION_WORDS.sub(" ", value).translate(_BRACKETS).replace("|", "/")
    value = re.sub(r"\s+", " ", re.sub(r"[#;]", " ", value))
    value = re.sub(r"\s+", " ", _ALLOWED_LABEL.sub("", value)).strip(" -")
    limit = max(0, int(max_length))
    if limit and len(value) > limit:
        value = value[: limit - 1].rstrip(" -") + "…"
    if not value:
        return "node"
    return (
        value.replace("&", "&amp;").replace('"', "&quot;")
        .replace("<", "&lt;").replace(">", "&gt;")
    )




def _select_nodes(graph: RepoGraph, max_nodes: int) -> tuple[GraphNode, ...]:
    degree: Counter[str] = Counter()
    for edge in graph.edges:
        degree[edge.source] += 1
        if edge.target != edge.source:
            degree[edge.target] += 1
    ranked = sorted(
        graph.nodes,
        key=lambda node: (LAYER_ORDER.get(node.layer, len(LAYER_ORDER)), -degree[node.id], node.id),
    )
    selected = ranked[: max(0, max_nodes)]
    return tuple(sorted(selected, key=lambda node: (LAYER_ORDER.get(node.layer, len(LAYER_ORDER)), node.id)))


def _node_line(node_id: str, node: GraphNode, max_label: int) -> str:
    raw_label = str(node.label or "").strip()
    raw_file = str(node.file or "").strip()
    label = sanitize_mermaid_label(raw_label, max_length=max_label) if raw_label else ""
    file_name = sanitize_mermaid_label(raw_file, max_length=max_label) if raw_file else ""
    if label and file_name and label != file_name:
        rendered = f"{label}<br/>{file_name}"
    else:
        rendered = label or file_name or "node"
    return f'{node_id}["{rendered}"]'


def _edge_line(
    source_id: str,
    target_id: str,
    edge: GraphEdge,
    max_label: int,
    target: GraphNode | None = None,
) -> str:
    display = edge.label
    if edge.kind is EdgeKind.CALLS_EXTERNAL:
        service = (
            target.label
            if target is not None and target.kind is NodeKind.EXTERNAL_SERVICE
            else edge.label.split(" ", 1)[0]
        )
        display = f"calls {service or 'external service'}"
    if display:
        label = sanitize_mermaid_label(display, max_length=max_label)
        return f'{source_id} -->|"{label}"| {target_id}'
    return f"{source_id} --> {target_id}"


def _select_clusters(graph: RepoGraph, max_clusters: int) -> tuple[tuple[ClusterSummary, ...], int]:
    clusters: list[ClusterSummary] = list(graph.clusters)
    total = len(clusters)
    if not clusters and graph.nodes:
        by_layer: dict[Layer, list[GraphNode]] = {}
        for node in graph.nodes:
            by_layer.setdefault(node.layer, []).append(node)
        for layer in LAYER_ORDER:
            nodes = by_layer.get(layer, [])
            if not nodes:
                continue
            severities = [node.max_severity for node in nodes if node.max_severity is not None]
            clusters.append(ClusterSummary(
                id=f"cluster:layer_{layer.value}", label=_LANE_LABELS[layer],
                kind="layer",  # type: ignore[arg-type]
                node_count=len(nodes), file_count=sum(1 for node in nodes if node.file),
                max_severity=(min(severities, key=lambda item: _RISK_RANK.get(item, 3)) if severities else None),
                members=tuple(node.id for node in nodes),
            ))
        total = len(clusters)
    ranked = sorted(clusters, key=lambda cluster: (-_cluster_node_count(graph, cluster), cluster.id))
    return tuple(ranked[: max(0, max_clusters)]), max(0, total - max_clusters)


def _cluster_node_count(graph: RepoGraph, cluster: ClusterSummary) -> int:
    if cluster.node_count:
        return cluster.node_count
    return len(cluster.members) or sum(1 for node in graph.nodes if node.cluster == cluster.id)


def _cluster_member_ids(graph: RepoGraph, cluster: ClusterSummary) -> tuple[str, ...]:
    return cluster.members or tuple(node.id for node in graph.nodes if node.cluster == cluster.id)


def _cluster_severity(graph: RepoGraph, cluster: ClusterSummary) -> Severity | None:
    if cluster.max_severity is not None:
        return cluster.max_severity
    members = set(_cluster_member_ids(graph, cluster))
    severities = [
        node.max_severity for node in graph.nodes
        if node.id in members and node.max_severity is not None
    ]
    return min(severities, key=lambda item: _RISK_RANK.get(item, 3)) if severities else None


def _aggregate_cluster_edges(
    graph: RepoGraph,
    selected_clusters: tuple[ClusterSummary, ...],
) -> list[tuple[int, int, str, int]]:
    node_to_cluster: dict[str, int] = {}
    for index, cluster in enumerate(selected_clusters):
        for member_id in _cluster_member_ids(graph, cluster):
            node_to_cluster[member_id] = index
    grouped: dict[tuple[int, int], list[GraphEdge]] = {}
    for edge in graph.edges:
        source, target = node_to_cluster.get(edge.source), node_to_cluster.get(edge.target)
        if source is not None and target is not None and source != target:
            grouped.setdefault((source, target), []).append(edge)
    aggregates: list[tuple[int, int, str, int]] = []
    for (source, target), edges in grouped.items():
        kinds = {edge.kind for edge in edges}
        label = f"{len(edges)} {next(iter(kinds)).value}" if len(kinds) == 1 else f"{len(edges)} edges"
        aggregates.append((source, target, label, len(edges)))
    return sorted(aggregates, key=lambda item: (-item[3], item[0], item[1]))


def _render_full(
    graph: RepoGraph, *, max_nodes: int, max_clusters: int, max_label: int
) -> str:
    selected = _select_nodes(graph, max_nodes)
    node_ids = {node.id: f"n{index:03d}" for index, node in enumerate(selected, start=1)}
    lines: list[str] = ["flowchart LR", "%% vibecheck schema 2.1"]
    for layer in LAYER_ORDER:
        lane_nodes = [node for node in selected if node.layer is layer]
        if not lane_nodes:
            continue
        lines.append(f'subgraph lane_{layer.value}["{_LANE_LABELS[layer]}"]')
        lines.extend(f"  {_node_line(node_ids[node.id], node, max_label)}" for node in lane_nodes)
        lines.append("end")
    for node in selected:
        risk_class = _RISK_CLASSES.get(node.max_severity) if node.max_severity is not None else None
        if risk_class:
            lines.append(f"class {node_ids[node.id]} {risk_class}")
    selected_edges = [
        edge for edge in graph.edges if edge.source in node_ids and edge.target in node_ids
    ]
    selected_edges.sort(key=lambda edge: (
        node_ids[edge.source], EDGE_KIND_ORDER.get(edge.kind, len(EDGE_KIND_ORDER)),
        node_ids[edge.target], edge.id,
    ))
    nodes_by_id = {node.id: node for node in selected}
    lines.extend(
        _edge_line(
            node_ids[edge.source],
            node_ids[edge.target],
            edge,
            max_label,
            nodes_by_id.get(edge.target),
        )
        for edge in selected_edges
    )
    if len(graph.nodes) > max(0, max_nodes):
        lines.append(f"%% nodes omitted: {len(graph.nodes) - max(0, max_nodes)}")
    if len(graph.clusters) > max(0, max_clusters):
        lines.append(f"%% clusters omitted: {len(graph.clusters) - max(0, max_clusters)}")
    lines.extend(_CLASS_DEFS)
    return "\n".join(lines) + "\n"


def _render_clustered(
    graph: RepoGraph, *, max_clusters: int, max_label: int, max_lines: int
) -> str:
    budget = max(8, int(max_lines))
    selected, omitted_by_cap = _select_clusters(graph, max_clusters)
    lines: list[str] = ["flowchart LR", "%% vibecheck schema 2.1", *_CLASS_DEFS]
    content_slots = max(0, budget - len(lines) - 3)
    node_slots = min(len(selected), max(1, content_slots // 2)) if selected else 0
    emitted_clusters = selected[:node_slots]
    cluster_ids = tuple(f"c{index:03d}" for index in range(1, len(selected) + 1))
    for index, cluster in enumerate(emitted_clusters):
        suffix = f" ({_cluster_node_count(graph, cluster)} files)"
        label = sanitize_mermaid_label(cluster.label, max_length=max(1, max_label - len(suffix)))
        lines.append(f'{cluster_ids[index]}["{label}{suffix}"]')
    for index, cluster in enumerate(emitted_clusters):
        severity = _cluster_severity(graph, cluster)
        risk_class = _RISK_CLASSES.get(severity) if severity is not None else None
        if risk_class and len(lines) < budget - 3:
            lines.append(f"class {cluster_ids[index]} {risk_class}")
    aggregates = _aggregate_cluster_edges(graph, selected)
    available_edges = [
        item
        for item in aggregates
        if item[0] < len(emitted_clusters) and item[1] < len(emitted_clusters)
    ]
    emitted_edges = 0
    for source, target, label, _ in available_edges:
        if len(lines) >= budget - 3:
            break
        safe_label = sanitize_mermaid_label(label, max_length=max_label)
        lines.append(f'{cluster_ids[source]} -->|"{safe_label}"| {cluster_ids[target]}')
        emitted_edges += 1
    omitted_clusters = omitted_by_cap + (len(selected) - len(emitted_clusters))
    omitted_edges = len(aggregates) - emitted_edges
    omitted_nodes = max(0, len(graph.nodes) - MERMAID_MAX_NODES)
    if omitted_nodes > 0 and len(lines) < budget:
        lines.append(f"%% nodes omitted: {omitted_nodes}")
    if omitted_clusters > 0 and len(lines) < budget:
        lines.append(f"%% clusters omitted: {omitted_clusters}")
    if omitted_edges > 0 and len(lines) < budget:
        lines.append(f"%% edges omitted: {omitted_edges}")
    return "\n".join(lines[:budget]) + "\n"


def to_mermaid(
    graph: RepoGraph,
    *,
    detail: str = "auto",
    max_nodes: int | None = None,
    max_clusters: int = MERMAID_MAX_CLUSTERS,
    max_label: int = MERMAID_MAX_LABEL,
    max_lines: int = MERMAID_DEFAULT_MAX_LINES,
) -> str:
    """Project *graph* to a deterministic, bounded Mermaid flowchart."""
    if detail not in {"auto", "clustered", "full"}:
        raise ValueError(f"detail must be auto, clustered, or full; got {detail!r}")
    if max_nodes is not None:
        return _render_full(graph, max_nodes=max(0, max_nodes), max_clusters=max_clusters, max_label=max_label)
    if detail in {"auto", "full"}:
        full = _render_full(graph, max_nodes=MERMAID_MAX_NODES, max_clusters=max_clusters, max_label=max_label)
        if detail == "full" or (len(graph.nodes) <= MERMAID_MAX_NODES and len(full.splitlines()) <= max_lines):
            return full
    return _render_clustered(graph, max_clusters=max_clusters, max_label=max_label, max_lines=max_lines)


__all__ = [
    "MERMAID_DEFAULT_MAX_LINES",
    "MERMAID_MAX_CLUSTERS",
    "MERMAID_MAX_LABEL",
    "MERMAID_MAX_NODES",
    "sanitize_mermaid_label",
    "to_mermaid",
]
