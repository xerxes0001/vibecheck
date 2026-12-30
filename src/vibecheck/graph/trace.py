"""Bounded upstream and downstream graph tracing."""

from __future__ import annotations

from collections import deque

from vibecheck.graph.cycles import _FILE_KINDS, _edge_adjacency
from vibecheck.graph.models import (
    MAX_TRACE_DEPTH,
    GraphNode,
    NodeKind,
    RepoGraph,
    TraceNeighbor,
    TraceResult,
)
from vibecheck.models import normalize_relative_path


def _resolve_trace_node(
    graph: RepoGraph,
    target: str,
) -> tuple[GraphNode | None, int]:
    nodes = list(graph.nodes)
    exact_id = [node for node in nodes if node.id == target]
    if exact_id:
        return exact_id[0], len(exact_id)
    normalized = normalize_relative_path(target)
    if normalized:
        by_file = [node for node in nodes if node.file == normalized]
        if by_file:
            by_file.sort(
                key=lambda node: (
                    0
                    if node.id in {
                        f"file:{normalized}",
                        f"entry:{normalized}",
                        f"config:{normalized}",
                    }
                    else 1
                    if node.kind in _FILE_KINDS
                    else 2,
                    node.id,
                )
            )
            return by_file[0], 1
    route_path = target.strip()
    if route_path:
        by_route = [
            node
            for node in nodes
            if node.kind is NodeKind.API_ROUTE
            and node.label in {route_path, route_path.rstrip("/") or "/"}
        ]
        if by_route:
            by_route.sort(key=lambda node: node.id)
            return by_route[0], 1
    lowered = target.casefold()
    matches = sorted(
        (
            node
            for node in nodes
            if lowered in node.id.casefold()
            or lowered in node.file.casefold()
            or lowered in node.label.casefold()
        ),
        key=lambda node: node.id,
    )
    if matches:
        return matches[0], len(matches)
    return None, 0


def _trace_neighbors(
    start_id: str,
    graph: RepoGraph,
    *,
    direction: str,
    limit: int,
) -> tuple[tuple[TraceNeighbor, ...], set[str], bool]:
    outgoing, incoming = _edge_adjacency(graph)
    visited = {start_id}
    results: list[TraceNeighbor] = []
    edge_ids: set[str] = set()
    queue: deque[tuple[str, int]] = deque([(start_id, 0)])
    truncated = False
    while queue:
        node_id, depth = queue.popleft()
        if depth >= MAX_TRACE_DEPTH:
            continue
        edges = incoming.get(node_id, ()) if direction == "up" else outgoing.get(
            node_id, ()
        )
        for edge in edges:
            neighbor = edge.source if direction == "up" else edge.target
            if neighbor in visited:
                continue
            if len(results) >= limit:
                truncated = True
                break
            visited.add(neighbor)
            edge_ids.add(edge.id)
            results.append(
                TraceNeighbor(
                    node_id=neighbor,
                    depth=depth + 1,
                    via_kind=edge.kind.value,
                )
            )
            queue.append((neighbor, depth + 1))
        if truncated:
            break
    return tuple(results), edge_ids, truncated


def trace_flow(
    graph: RepoGraph,
    target: str,
    *,
    max_upstream: int = 40,
    max_downstream: int = 40,
) -> TraceResult:
    """Return a bounded upstream/downstream neighborhood for *target*."""
    node, match_count = _resolve_trace_node(graph, target)
    if node is None:
        return TraceResult(query=target, node=None, match_count=0)
    nodes_by_id = {item.id: item for item in graph.nodes}
    upstream, upstream_edges, up_truncated = _trace_neighbors(
        node.id, graph, direction="up", limit=max_upstream
    )
    downstream, downstream_edges, down_truncated = _trace_neighbors(
        node.id, graph, direction="down", limit=max_downstream
    )
    neighbor_ids = {item.node_id for item in (*upstream, *downstream)}
    included = {node.id, *neighbor_ids}
    edge_ids = sorted(
        {
            edge.id
            for edge in graph.edges
            if edge.source in included or edge.target in included
        }
        | upstream_edges
        | downstream_edges
    )
    matching_flows = sorted(
        (
            flow
            for flow in graph.flows
            if node.id in flow.steps
        ),
        key=lambda flow: flow.id,
    )
    truncated = (
        up_truncated
        or down_truncated
        or len(edge_ids) > 80
        or len(matching_flows) > 10
    )
    flows = tuple(matching_flows[:10])
    env_reads: set[str] = set()
    external_services: set[str] = set()
    db_tables: set[str] = set()
    for node_id in sorted(included):
        item = nodes_by_id.get(node_id)
        if item is None:
            continue
        env_reads.update(item.env_reads)
        if item.kind is NodeKind.ENV_VAR:
            env_reads.add(item.label)
        elif item.kind is NodeKind.EXTERNAL_SERVICE:
            external_services.add(item.label)
        elif item.kind is NodeKind.DATA_MODEL:
            db_tables.add(item.label)
    env_tuple = tuple(sorted(env_reads))
    external_tuple = tuple(sorted(external_services))
    db_tuple = tuple(sorted(db_tables))
    if len(env_tuple) > 20 or len(external_tuple) > 20 or len(db_tuple) > 20:
        truncated = True
    return TraceResult(
        query=target,
        node=node,
        match_count=match_count,
        upstream=upstream,
        downstream=downstream,
        flows=flows,
        edge_ids=tuple(edge_ids[:80]),
        env=env_tuple[:20],
        external_services=external_tuple[:20],
        db_tables=db_tuple[:20],
        truncated=truncated,
    )

