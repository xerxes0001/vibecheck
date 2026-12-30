"""Inline SVG generation for the architecture map."""

from __future__ import annotations

from typing import Final

from vibecheck.graph.models import (
    LAYER_ORDER,
    ClusterSummary,
    GraphEdge,
    GraphNode,
    Layer,
)
from vibecheck.report._assets import escape_text
from vibecheck.report._map_view import (
    _aggregate_cluster_edges,
    _display_nodes,
    _e,
    _lane_positions,
    _ViewEdge,
    _ViewNode,
)

_LANE_LABELS: Final[dict[Layer, str]] = {
    Layer.CLIENT: "Client / UI",
    Layer.API: "API & Routes",
    Layer.LOGIC: "Logic & Services",
    Layer.DATA: "Data / Env / Models",
    Layer.EXTERNAL: "External Services",
    Layer.INFRA: "Infrastructure",
}


def _render_node_svg(node: _ViewNode, x: int, y: int) -> str:
    classes = "vc-node vc-cluster" if node.cluster_id else "vc-node"
    cluster_attr = (
        f' data-cluster-id="{_e(node.cluster_id)}"' if node.cluster_id else ""
    )
    label = _e(node.label[:42])
    file_name = _e(node.file[:46])
    aria = _e(
        f"{node.label}. {node.file}. {node.layer.value} layer. "
        f"risk {node.risk}."
    )
    return (
        f'<g class="{classes}" data-node-id="{_e(node.node_id)}" '
        f'data-kind="{_e(node.kind)}" data-layer="{_e(node.layer.value)}" '
        f'data-risk="{_e(node.risk)}" data-cluster="{_e(node.cluster)}"'
        f"{cluster_attr} tabindex=\"0\" role=\"button\" aria-label=\"{aria}\" "
        f'transform="translate({x} {y})">'
        f'<rect class="vc-card" width="210" height="56" rx="10"></rect>'
        f'<rect width="5" height="56" rx="3" '
        f'fill="var(--vc-{_e(node.layer.value)})"></rect>'
        f'<text class="vc-node-label" x="13" y="23">{label}</text>'
        f'<text class="vc-node-file" x="13" y="42">{file_name}</text>'
        f"</g>"
    )


def _edge_path(start: tuple[int, int], end: tuple[int, int]) -> str:
    x1, y1 = start[0] + 210, start[1] + 28
    x2, y2 = end[0], end[1] + 28
    middle = (x1 + x2) // 2
    return f"M {x1} {y1} C {middle} {y1}, {middle} {y2}, {x2} {y2}"


def _render_svg(
    *,
    detail_effective: str,
    selected_nodes: tuple[GraphNode, ...],
    selected_clusters: tuple[ClusterSummary, ...],
    selected_edges: tuple[GraphEdge, ...],
) -> str:
    view_nodes, node_to_cluster = _display_nodes(
        detail_effective=detail_effective,
        selected_nodes=selected_nodes,
        selected_clusters=selected_clusters,
    )
    lanes: dict[str, list[_ViewNode]] = {layer.value: [] for layer in Layer}
    for node in view_nodes:
        lanes[node.layer.value].append(node)
    positions, height = _lane_positions(lanes)

    lane_markup: list[str] = []
    for layer in LAYER_ORDER:
        label = layer.value
        lane_nodes = lanes[label]
        lane_index = list(LAYER_ORDER).index(layer)
        x = 26 + lane_index * 235
        lane_markup.append(
            f'<g id="vc-lane-{label}" class="vc-lane" data-layer="{label}">'
            f'<rect x="{x}" y="12" width="210" height="46" rx="10" '
            f'fill="var(--vc-{label})" stroke="var(--vc-border)"></rect>'
            f'<text class="vc-lane-header" x="{x + 12}" y="40">'
            f'{escape_text(_LANE_LABELS[layer])}</text>'
            + "".join(
                _render_node_svg(node, *positions[node.node_id])
                for node in lane_nodes
            )
            + "</g>"
        )

    if detail_effective == "clustered":
        raw_edges = _aggregate_cluster_edges(selected_edges, node_to_cluster)
        view_edges = [
            _ViewEdge(
                edge_id=item["edge_id"],
                source=item["source"],
                target=item["target"],
                kind=item["kind"],
                confidence=item["confidence"],
            )
            for item in raw_edges
        ]
    else:
        view_edges = [
            _ViewEdge(
                edge_id=edge.id,
                source=edge.source,
                target=edge.target,
                kind=edge.kind.value,
                confidence=edge.confidence.value,
                label=edge.label,
            )
            for edge in selected_edges
        ]

    edge_markup: list[str] = []
    for edge in view_edges:
        if edge.source not in positions or edge.target not in positions:
            continue
        path = _edge_path(positions[edge.source], positions[edge.target])
        edge_markup.append(
            f'<path class="vc-edge" d="{path}" '
            f'data-edge-id="{_e(edge.edge_id)}" '
            f'data-source="{_e(edge.source)}" data-target="{_e(edge.target)}" '
            f'data-kind="{_e(edge.kind)}" '
            f'data-confidence="{_e(edge.confidence)}"></path>'
        )

    return (
        f'<svg id="vc-svg" viewBox="0 0 1440 {height}" role="img" '
        f'aria-label="Interactive architecture swimlane map">'
        f'<g id="vc-canvas">'
        + "".join(edge_markup)
        + "".join(lane_markup)
        + "</g></svg>"
    )
