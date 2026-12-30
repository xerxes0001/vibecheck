"""Request-flow construction from graph routes and entrypoints."""

from __future__ import annotations

import hashlib
import re
from collections import deque
from collections.abc import Mapping, Sequence

from vibecheck.graph.canonical import canonical_graph_text
from vibecheck.graph.cycles import _edge_adjacency
from vibecheck.graph.models import (
    MAX_FLOW_STEPS,
    MAX_FLOWS,
    MAX_TRACE_DEPTH,
    EdgeKind,
    GraphEdge,
    GraphNode,
    Layer,
    NodeKind,
    RepoGraph,
    RequestFlow,
)
from vibecheck.models import Severity

_TERMINAL_PRIORITY = {
    NodeKind.DATA_MODEL: 5,
    NodeKind.EXTERNAL_SERVICE: 4,
    NodeKind.ENV_VAR: 3,
    NodeKind.SERVICE_MODULE: 2,
    NodeKind.ENTRYPOINT: 1,
}
_ELIGIBLE_FLOW_EDGES = {
    EdgeKind.IMPORTS,
    EdgeKind.HANDLES_ROUTE,
    EdgeKind.QUERIES_TABLE,
    EdgeKind.CALLS_EXTERNAL,
    EdgeKind.READS_ENV,
    EdgeKind.GUARDED_BY_AUTH,
}
_SEVERITY_RANK = {
    Severity.FIX_NOW: 3,
    Severity.FIX_SOON: 2,
    Severity.MINOR: 1,
}


def _flow_id(
    entry: str,
    exit_id: str,
    method: str,
    path: str,
    used_ids: set[str],
) -> str:
    digest = hashlib.sha256(
        f"{entry}|{exit_id}|{method}|{path}".encode()
    ).hexdigest()[:12]
    base = f"flow:{digest}"
    candidate = base
    suffix = 2
    while candidate in used_ids:
        candidate = f"{base}#{suffix}"
        suffix += 1
    used_ids.add(candidate)
    return candidate


def _method_and_path(graph: RepoGraph, route_id: str) -> tuple[str, str]:
    node = next((item for item in graph.nodes if item.id == route_id), None)
    if node is None:
        return "", ""
    method = ""
    handle_edges = sorted(
        (
            edge
            for edge in graph.edges
            if edge.kind is EdgeKind.HANDLES_ROUTE and edge.target == route_id
        ),
        key=lambda edge: (edge.file, edge.line or 0, edge.source, edge.id),
    )
    if handle_edges:
        parts = [
            part.upper()
            for part in re.split(r"[,/\s]+", handle_edges[0].label)
            if part
        ]
        method = "/".join(parts)
    return canonical_graph_text(method), canonical_graph_text(node.label)


def _max_severity_for_flow(
    graph: RepoGraph,
    steps: Sequence[str],
) -> tuple[Severity | None, str, tuple[str, ...]]:
    nodes_by_id = {node.id: node for node in graph.nodes}
    severities: list[tuple[Severity, GraphNode]] = []
    finding_ids: set[str] = set()
    for node_id in steps:
        node = nodes_by_id.get(node_id)
        if node is None:
            continue
        finding_ids.update(canonical_graph_text(item) for item in node.finding_ids)
        if node.max_severity is not None:
            severities.append((node.max_severity, node))
    if not severities:
        return None, "", tuple(sorted(finding_ids))
    severity, node = max(
        severities,
        key=lambda item: (
            _SEVERITY_RANK[item[0]],
            item[1].file,
            item[1].id,
        ),
    )
    location = canonical_graph_text(node.file or node.id)
    return (
        severity,
        f"{severity.value} finding in {location}",
        tuple(sorted(finding_ids)),
    )


def _traverse_flow_nodes(
    start: str | Sequence[str],
    graph: RepoGraph,
    outgoing: Mapping[str, Sequence[GraphEdge]],
) -> tuple[list[str], dict[str, int]]:
    initial = [start] if isinstance(start, str) else list(start)
    steps = list(dict.fromkeys(initial))
    depths = {node_id: 0 for node_id in steps}
    queue: deque[tuple[str, int]] = deque(
        (node_id, 0) for node_id in initial
    )
    while queue:
        node_id, depth = queue.popleft()
        if depth >= MAX_TRACE_DEPTH:
            continue
        for edge in outgoing.get(node_id, ()):
            if edge.kind not in _ELIGIBLE_FLOW_EDGES:
                continue
            if edge.target in depths:
                continue
            if len(steps) >= MAX_FLOW_STEPS:
                return steps, depths
            depths[edge.target] = depth + 1
            steps.append(edge.target)
            queue.append((edge.target, depth + 1))
    return steps, depths


def _terminal_node(
    graph: RepoGraph,
    candidates: Sequence[str],
    depths: Mapping[str, int],
) -> str | None:
    nodes_by_id = {node.id: node for node in graph.nodes}
    ranked = [
        node
        for node_id in candidates
        if (node := nodes_by_id.get(node_id)) is not None
        and node.kind in _TERMINAL_PRIORITY
    ]
    if not ranked:
        return None
    return min(
        ranked,
        key=lambda node: (
            -_TERMINAL_PRIORITY[node.kind],
            depths.get(node.id, 0),
            node.id,
        ),
    ).id


def _build_flows(graph: RepoGraph) -> tuple[RequestFlow, ...]:
    nodes_by_id = {node.id: node for node in graph.nodes}
    outgoing, incoming = _edge_adjacency(graph)
    flows: list[RequestFlow] = []
    used_ids: set[str] = set()
    route_handled_entries: set[str] = set()

    for route_node in sorted(
        (node for node in graph.nodes if node.kind is NodeKind.API_ROUTE),
        key=lambda node: node.id,
    ):
        method, path = _method_and_path(graph, route_node.id)
        handle_edges = [
            edge
            for edge in incoming.get(route_node.id, ())
            if edge.kind is EdgeKind.HANDLES_ROUTE
        ]
        handler_id = (
            min((edge.source for edge in handle_edges), default=None)
        )
        if handler_id is not None:
            route_handled_entries.add(handler_id)
        callers = sorted(
            edge.source
            for edge in incoming.get(route_node.id, ())
            if edge.kind is EdgeKind.CALLS_API
            and edge.source in nodes_by_id
            and nodes_by_id[edge.source].layer is Layer.CLIENT
        )
        entry = callers[0] if callers else route_node.id
        start = handler_id or route_node.id
        traversal, depths = _traverse_flow_nodes(start, graph, outgoing)
        visited = list(dict.fromkeys([entry, route_node.id, *traversal]))
        for prefix_id in (entry, route_node.id):
            depths.setdefault(prefix_id, 0)
        exit_id = _terminal_node(graph, visited, depths)
        if exit_id is None:
            exit_id = route_node.id
        ordered_steps = tuple(
            [item for item in dict.fromkeys(visited) if item != exit_id]
            + [exit_id]
        )
        guarded = any(
            edge.kind is EdgeKind.GUARDED_BY_AUTH
            and (edge.source in ordered_steps or edge.target in ordered_steps)
            for edge in graph.edges
        )
        env_reads: set[str] = set()
        external_services: set[str] = set()
        db_tables: set[str] = set()
        for node_id in ordered_steps:
            node = nodes_by_id.get(node_id)
            if node is None:
                continue
            env_reads.update(
                canonical_graph_text(value) for value in node.env_reads
            )
            if node.kind is NodeKind.ENV_VAR:
                env_reads.add(canonical_graph_text(node.label))
            elif node.kind is NodeKind.EXTERNAL_SERVICE:
                external_services.add(canonical_graph_text(node.label))
            elif node.kind is NodeKind.DATA_MODEL:
                db_tables.add(canonical_graph_text(node.label))
        risk, risk_reason, finding_ids = _max_severity_for_flow(
            graph, ordered_steps
        )
        flows.append(
            RequestFlow(
                id=_flow_id(entry, exit_id, method, path, used_ids),
                entry=entry,
                exit=exit_id,
                steps=ordered_steps,
                method=method,
                path=path,
                guarded=guarded,
                risk=risk,
                risk_reason=risk_reason,
                finding_ids=finding_ids,
                env_reads=tuple(sorted(env_reads)),
                external_services=tuple(sorted(external_services)),
                db_tables=tuple(sorted(db_tables)),
            )
        )

    for node in sorted(graph.nodes, key=lambda item: item.id):
        if node.kind is not NodeKind.ENTRYPOINT or node.id in route_handled_entries:
            continue
        if any(
            edge.kind is EdgeKind.HANDLES_ROUTE for edge in outgoing.get(node.id, ())
        ):
            continue
        eligible_targets = [
            edge
            for edge in outgoing.get(node.id, ())
            if edge.kind in {
                EdgeKind.CALLS_EXTERNAL,
                EdgeKind.QUERIES_TABLE,
                EdgeKind.READS_ENV,
                EdgeKind.IMPORTS,
            }
            and edge.target in nodes_by_id
            and nodes_by_id[edge.target].layer
            in {Layer.DATA, Layer.EXTERNAL, Layer.LOGIC}
        ]
        if not eligible_targets:
            continue
        visited, depths = _traverse_flow_nodes(node.id, graph, outgoing)
        exit_id = _terminal_node(graph, visited, depths)
        if exit_id is None or exit_id == node.id:
            continue
        ordered_steps = tuple(
            [item for item in dict.fromkeys(visited) if item != exit_id]
            + [exit_id]
        )
        guarded = any(
            edge.kind is EdgeKind.GUARDED_BY_AUTH
            and (edge.source in ordered_steps or edge.target in ordered_steps)
            for edge in graph.edges
        )
        env_reads: set[str] = set()
        external_services: set[str] = set()
        db_tables: set[str] = set()
        for node_id in ordered_steps:
            item = nodes_by_id.get(node_id)
            if item is None:
                continue
            env_reads.update(
                canonical_graph_text(value) for value in item.env_reads
            )
            if item.kind is NodeKind.ENV_VAR:
                env_reads.add(canonical_graph_text(item.label))
            elif item.kind is NodeKind.EXTERNAL_SERVICE:
                external_services.add(canonical_graph_text(item.label))
            elif item.kind is NodeKind.DATA_MODEL:
                db_tables.add(canonical_graph_text(item.label))
        risk, risk_reason, finding_ids = _max_severity_for_flow(
            graph, ordered_steps
        )
        flows.append(
            RequestFlow(
                id=_flow_id(node.id, exit_id, "", "", used_ids),
                entry=node.id,
                exit=exit_id,
                steps=ordered_steps,
                guarded=guarded,
                risk=risk,
                risk_reason=risk_reason,
                finding_ids=finding_ids,
                env_reads=tuple(sorted(env_reads)),
                external_services=tuple(sorted(external_services)),
                db_tables=tuple(sorted(db_tables)),
            )
        )

    return tuple(
        sorted(
            flows,
            key=lambda flow: (
                flow.entry,
                flow.exit,
                flow.method,
                flow.path,
                flow.id,
            ),
        )[:MAX_FLOWS]
    )
