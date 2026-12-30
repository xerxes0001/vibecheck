"""Deterministic directory/domain clustering for RepoGraph."""

from __future__ import annotations

import dataclasses
from collections import defaultdict

from vibecheck.graph.canonical import canonical_graph_text
from vibecheck.graph.models import (
    CLUSTER_LIMIT,
    DEFAULT_FINDING_COUNTS,
    ClusterKind,
    ClusterSummary,
    NodeKind,
    RepoGraph,
)
from vibecheck.models import Severity, normalize_relative_path

_SEVERITY_RANK = {
    Severity.FIX_NOW: 3,
    Severity.FIX_SOON: 2,
    Severity.MINOR: 1,
}
_KIND_ORDER = {
    ClusterKind.DIRECTORY: 0,
    ClusterKind.LAYER: 1,
    ClusterKind.OTHER: 2,
}


def _root_cluster_id(key: str) -> str:
    if key == ".":
        return "cluster:root"
    return f"cluster:{key}"


def cluster_id_for(file: str, kind: NodeKind) -> str:
    """Return the deterministic base cluster ID for a node file and kind."""
    if kind is NodeKind.EXTERNAL_SERVICE:
        return "cluster:external"
    normalized = canonical_graph_text(normalize_relative_path(file) or "")
    if not normalized:
        return "cluster:root"
    parts = [part for part in normalized.split("/") if part]
    if len(parts) <= 1:
        return "cluster:root"
    if len(parts) == 2:
        return f"cluster:{parts[0]}"
    return f"cluster:{parts[0]}/{parts[1]}"


def _base_key_for_file(file: str) -> str:
    normalized = canonical_graph_text(normalize_relative_path(file) or "")
    if not normalized:
        return "."
    parts = [part for part in normalized.split("/") if part]
    if len(parts) <= 1:
        return "."
    if len(parts) == 2:
        return parts[0]
    return f"{parts[0]}/{parts[1]}"


def _neighbor_files(graph: RepoGraph, node_id: str) -> list[str]:
    files: list[str] = []
    nodes_by_id = {node.id: node for node in graph.nodes}
    for edge in graph.edges:
        other: str | None = None
        if edge.source == node_id:
            other = edge.target
        elif edge.target == node_id:
            other = edge.source
        if other is None:
            continue
        file = canonical_graph_text(nodes_by_id[other].file)
        normalized = normalize_relative_path(file) or ""
        if normalized:
            files.append(normalized)
    return sorted(files)


def _base_key_for_node(
    node_file: str,
    node_kind: NodeKind,
    neighbor_files: list[str],
) -> str:
    if node_kind is NodeKind.EXTERNAL_SERVICE:
        return "external"
    normalized = canonical_graph_text(node_file)
    if normalized:
        return _base_key_for_file(normalized)
    if neighbor_files:
        return _base_key_for_file(neighbor_files[0])
    return "."


def _parent_key(key: str) -> str | None:
    if key == ".":
        return None
    if "/" in key:
        return key.rsplit("/", 1)[0]
    return "."


def _initial_groups(graph: RepoGraph) -> dict[str, list[str]]:
    groups: dict[str, list[str]] = defaultdict(list)
    for node in sorted(graph.nodes, key=lambda item: item.id):
        neighbours = _neighbor_files(graph, node.id) if not node.file else []
        key = _base_key_for_node(node.file, node.kind, neighbours)
        groups[key].append(node.id)
    return {key: sorted(members) for key, members in groups.items()}


def _merge_singletons(groups: dict[str, list[str]]) -> dict[str, list[str]]:
    groups = {key: list(members) for key, members in groups.items()}
    changed = True
    while changed:
        changed = False
        for key in sorted(groups):
            if key in {".", "external"} or len(groups.get(key, ())) != 1:
                continue
            parent = _parent_key(key)
            if parent is None or parent not in groups:
                continue
            groups[parent].extend(groups.pop(key))
            groups[parent] = sorted(set(groups[parent]))
            changed = True
            break
    return groups


def _cap_groups(
    groups: dict[str, list[str]],
    max_clusters: int,
) -> dict[str, list[str]]:
    if len(groups) <= max_clusters:
        return groups
    if max_clusters <= 0:
        return {}
    keep_count = max_clusters - 1
    ranked = sorted(
        groups.items(),
        key=lambda item: (-len(item[1]), item[0]),
    )
    kept = dict(ranked[:keep_count])
    omitted: list[str] = []
    for _key, members in ranked[keep_count:]:
        omitted.extend(members)
    if omitted:
        kept["other"] = sorted(omitted)
    return kept


def _final_groups(
    graph: RepoGraph,
    max_clusters: int,
) -> dict[str, list[str]]:
    return _cap_groups(_merge_singletons(_initial_groups(graph)), max_clusters)


def _cluster_layout(
    graph: RepoGraph,
    max_clusters: int,
) -> tuple[
    dict[str, str],
    tuple[ClusterSummary, ...],
]:
    groups = _final_groups(graph, max_clusters)
    assignment = {
        node_id: _root_cluster_id(key)
        for key, members in groups.items()
        for node_id in members
    }
    nodes_by_id = {node.id: node for node in graph.nodes}
    degree: dict[str, int] = {node.id: 0 for node in graph.nodes}
    internal: dict[str, int] = defaultdict(int)
    cross: dict[str, int] = defaultdict(int)
    for edge in graph.edges:
        degree[edge.source] = degree.get(edge.source, 0) + 1
        degree[edge.target] = degree.get(edge.target, 0) + 1
        source_cluster = assignment.get(edge.source)
        target_cluster = assignment.get(edge.target)
        if source_cluster is None or target_cluster is None:
            continue
        if source_cluster == target_cluster:
            internal[source_cluster] += 1
        else:
            cross[source_cluster] += 1
            cross[target_cluster] += 1

    summaries: list[ClusterSummary] = []
    for key, members in groups.items():
        cluster_id = _root_cluster_id(key)
        if key == "external":
            kind = ClusterKind.LAYER
            label = "External services"
        elif key == "other":
            kind = ClusterKind.OTHER
            label = "Other"
        elif key == ".":
            kind = ClusterKind.DIRECTORY
            label = "(root)"
        else:
            kind = ClusterKind.DIRECTORY
            label = key
        member_nodes = [nodes_by_id[node_id] for node_id in members]
        finding_counts = {
            key_name: sum(
                node.finding_counts.get(key_name, 0) for node in member_nodes
            )
            for key_name in DEFAULT_FINDING_COUNTS
        }
        severities = [
            node.max_severity
            for node in member_nodes
            if node.max_severity is not None
        ]
        max_severity = (
            max(severities, key=lambda severity: _SEVERITY_RANK[severity])
            if severities
            else None
        )
        representative = min(
            members,
            key=lambda node_id: (-degree.get(node_id, 0), node_id),
        ) if members else ""
        summaries.append(
            ClusterSummary(
                id=cluster_id,
                label=canonical_graph_text(label),
                kind=kind,
                root=canonical_graph_text(key),
                node_count=len(members),
                file_count=len(
                    {node.file for node in member_nodes if node.file}
                ),
                internal_edge_count=internal.get(cluster_id, 0),
                cross_edge_count=cross.get(cluster_id, 0),
                finding_counts=finding_counts,
                max_severity=max_severity,
                members=tuple(members),
                representative=representative,
            )
        )
    summaries.sort(key=lambda cluster: (_KIND_ORDER[cluster.kind], cluster.id))
    return assignment, tuple(summaries)


def cluster_graph(
    graph: RepoGraph,
    *,
    max_clusters: int = CLUSTER_LIMIT,
) -> tuple[ClusterSummary, ...]:
    """Return deterministic directory/domain rollups for *graph*."""
    _assignment, summaries = _cluster_layout(graph, max_clusters)
    return summaries


def _with_clusters(
    graph: RepoGraph,
    *,
    max_clusters: int = CLUSTER_LIMIT,
) -> RepoGraph:
    assignment, summaries = _cluster_layout(graph, max_clusters)
    nodes = tuple(
        dataclasses.replace(node, cluster=assignment.get(node.id, ""))
        for node in graph.nodes
    )
    metrics = dataclasses.replace(
        graph.metrics,
        cluster_count=len(summaries),
    )
    return dataclasses.replace(
        graph,
        nodes=nodes,
        clusters=summaries,
        metrics=metrics,
    )


__all__ = [
    "_with_clusters",
    "cluster_graph",
    "cluster_id_for",
]
