"""Analytics orchestration and metric assembly."""

from __future__ import annotations

import dataclasses
from collections import Counter

from vibecheck.graph.cycles import detect_cycles
from vibecheck.graph.flows import _build_flows
from vibecheck.graph.hotspots import _top_hotspots, compute_degrees, find_orphans
from vibecheck.graph.models import Layer, NodeKind, RepoGraph
from vibecheck.graph.reading_order import select_reading_order
from vibecheck.models import Confidence


def compute_analytics(graph: RepoGraph) -> RepoGraph:
    """Recompute all derived graph metrics, flows, and reading order."""
    indegree, outdegree = compute_degrees(graph)
    nodes_by_id = {node.id: node for node in graph.nodes}
    cycles = detect_cycles(graph)
    orphans = find_orphans(graph)
    flows = _build_flows(graph)
    reading_order = select_reading_order(graph)
    layer_counts = Counter(node.layer.value for node in graph.nodes)
    kind_counts = Counter(node.kind.value for node in graph.nodes)
    confidence_counts = Counter(edge.confidence.value for edge in graph.edges)
    metrics = dataclasses.replace(
        graph.metrics,
        node_count=len(graph.nodes),
        edge_count=len(graph.edges),
        layer_counts={
            layer.value: layer_counts.get(layer.value, 0)
            for layer in Layer
        },
        kind_counts={
            kind.value: kind_counts.get(kind.value, 0)
            for kind in NodeKind
        },
        confidence_counts={
            confidence.value: confidence_counts.get(confidence.value, 0)
            for confidence in Confidence
        },
        cycle_count=len(cycles),
        cycles=cycles,
        orphan_node_ids=orphans,
        fan_in_hotspots=_top_hotspots(indegree, nodes_by_id),
        fan_out_hotspots=_top_hotspots(outdegree, nodes_by_id),
        max_fan_in=max(indegree.values(), default=0),
        max_fan_out=max(outdegree.values(), default=0),
        flow_count=len(flows),
        cluster_count=len(graph.clusters),
        file_count=len({node.file for node in graph.nodes if node.file}),
        incomplete=graph.incomplete or graph.metrics.incomplete,
    )
    return dataclasses.replace(
        graph,
        flows=flows,
        reading_order=reading_order,
        metrics=metrics,
    )
