"""Deterministic import cycles and shared edge adjacency."""

from __future__ import annotations

from collections import defaultdict

from vibecheck.graph.models import (
    EDGE_KIND_ORDER,
    EdgeKind,
    GraphEdge,
    NodeKind,
    RepoGraph,
)

_FILE_KINDS = {
    NodeKind.ENTRYPOINT,
    NodeKind.UI_PAGE,
    NodeKind.UI_COMPONENT,
    NodeKind.SERVICE_MODULE,
}
def _edge_adjacency(
    graph: RepoGraph,
) -> tuple[dict[str, list[GraphEdge]], dict[str, list[GraphEdge]]]:
    outgoing: dict[str, list[GraphEdge]] = defaultdict(list)
    incoming: dict[str, list[GraphEdge]] = defaultdict(list)
    for edge in graph.edges:
        outgoing[edge.source].append(edge)
        incoming[edge.target].append(edge)
    for values in outgoing.values():
        values.sort(
            key=lambda edge: (
                EDGE_KIND_ORDER[edge.kind],
                edge.target,
                edge.id,
            )
        )
    for values in incoming.values():
        values.sort(
            key=lambda edge: (
                EDGE_KIND_ORDER[edge.kind],
                edge.source,
                edge.id,
            )
        )
    return outgoing, incoming


def detect_cycles(graph: RepoGraph) -> tuple[tuple[str, ...], ...]:
    """Return normalized strongly connected components over import edges."""

    file_nodes = {node.id for node in graph.nodes if node.kind in _FILE_KINDS}
    adjacency: dict[str, list[str]] = {node_id: [] for node_id in file_nodes}
    for edge in graph.edges:
        if (
            edge.kind is EdgeKind.IMPORTS
            and edge.source in file_nodes
            and edge.target in file_nodes
        ):
            adjacency[edge.source].append(edge.target)
    for values in adjacency.values():
        values.sort()

    index = 0
    indices: dict[str, int] = {}
    lowlinks: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    components: list[list[str]] = []

    for start in sorted(adjacency):
        if start in indices:
            continue
        indices[start] = lowlinks[start] = index
        index += 1
        stack.append(start)
        on_stack.add(start)
        frames: list[tuple[str, int]] = [(start, 0)]

        while frames:
            node_id, next_index = frames[-1]
            neighbors = adjacency[node_id]
            if next_index < len(neighbors):
                neighbor = neighbors[next_index]
                frames[-1] = (node_id, next_index + 1)
                if neighbor not in indices:
                    indices[neighbor] = lowlinks[neighbor] = index
                    index += 1
                    stack.append(neighbor)
                    on_stack.add(neighbor)
                    frames.append((neighbor, 0))
                elif neighbor in on_stack:
                    lowlinks[node_id] = min(
                        lowlinks[node_id], indices[neighbor]
                    )
                continue
            frames.pop()
            if frames:
                parent = frames[-1][0]
                lowlinks[parent] = min(lowlinks[parent], lowlinks[node_id])
            if lowlinks[node_id] != indices[node_id]:
                continue
            component: list[str] = []
            while stack:
                member = stack.pop()
                on_stack.remove(member)
                component.append(member)
                if member == node_id:
                    break
            if len(component) >= 2:
                components.append(component)

    normalized: list[tuple[str, ...]] = []
    for component in components:
        ordered = sorted(component)
        minimum = ordered[0]
        position = component.index(minimum)
        rotated = tuple(component[position:] + component[:position])
        normalized.append(rotated)
    return tuple(sorted(normalized))

