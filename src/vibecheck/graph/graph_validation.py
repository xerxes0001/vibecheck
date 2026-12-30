"""Structural validation for RepoGraph 2.1."""

from __future__ import annotations

from vibecheck.graph.edge_builder import build_edge_id
from vibecheck.graph.models import RepoGraph


def validate_graph(graph: RepoGraph) -> None:
    """Raise ``ValueError`` when graph structure violates schema invariants."""
    if graph.schema_version != "2.1":
        raise ValueError("unsupported graph schema version")
    node_ids = [node.id for node in graph.nodes]
    if len(set(node_ids)) != len(node_ids):
        raise ValueError("node IDs must be unique")
    known_nodes = set(node_ids)
    edge_ids = [edge.id for edge in graph.edges]
    if len(set(edge_ids)) != len(edge_ids):
        raise ValueError("edge IDs must be unique")
    for edge in graph.edges:
        if edge.source not in known_nodes or edge.target not in known_nodes:
            raise ValueError(f"edge endpoint is missing: {edge.id}")
        if edge.id != build_edge_id(edge.source, edge.kind, edge.target):
            raise ValueError(f"edge ID does not match endpoints: {edge.id}")
    for flow in graph.flows:
        if flow.entry not in known_nodes or flow.exit not in known_nodes:
            raise ValueError(f"flow endpoint is missing: {flow.id}")
        for node_id in flow.steps:
            if node_id not in known_nodes:
                raise ValueError(f"flow step is missing: {node_id}")
    cluster_ids = {cluster.id for cluster in graph.clusters}
    for cluster in graph.clusters:
        for member in cluster.members:
            if member not in known_nodes:
                raise ValueError(f"cluster member is missing: {member}")
        if cluster.representative and cluster.representative not in cluster.members:
            raise ValueError("cluster representative must be a member")
    for node in graph.nodes:
        if graph.clusters and node.cluster not in cluster_ids:
            raise ValueError(f"node cluster is missing: {node.cluster}")
    if graph.metrics.node_count != len(graph.nodes):
        raise ValueError("metrics.node_count does not match nodes")
    if graph.metrics.edge_count != len(graph.edges):
        raise ValueError("metrics.edge_count does not match edges")
    if graph.metrics.flow_count != len(graph.flows):
        raise ValueError("metrics.flow_count does not match flows")
    if graph.metrics.cluster_count != len(graph.clusters):
        raise ValueError("metrics.cluster_count does not match clusters")
    if graph.metrics.cycle_count != len(graph.metrics.cycles):
        raise ValueError("metrics.cycle_count does not match cycles")
