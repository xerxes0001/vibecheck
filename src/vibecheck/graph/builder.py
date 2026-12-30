"""Deterministic RepoGraph construction from an immutable FileIndex snapshot."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Sequence
from pathlib import Path

from vibecheck.config import VibeCheckConfig, load_config
from vibecheck.filesystem import FileIndex, build_file_index
from vibecheck.graph._python_facts import collect_python_facts
from vibecheck.graph.analytics import compute_analytics
from vibecheck.graph.canonical import canonical_graph_text, public_target_label
from vibecheck.graph.clustering import _with_clusters
from vibecheck.graph.edge_builder import (
    _dedupe_edges,
    build_api_call_edges,
    build_edge_id,
    build_import_edges,
)
from vibecheck.graph.extractors.api import extract_api_calls, extract_routes
from vibecheck.graph.extractors.database import (
    extract_db_queries,
    extract_db_tables,
)
from vibecheck.graph.extractors.deploy import (
    extract_ci_configs,
    extract_deploy_configs,
)
from vibecheck.graph.extractors.env import extract_env_reads
from vibecheck.graph.extractors.js_imports import extract_js_imports
from vibecheck.graph.extractors.python import _sorted_imports
from vibecheck.graph.extractors.services import extract_service_calls
from vibecheck.graph.graph_validation import validate_graph
from vibecheck.graph.models import (
    NODE_KIND_ORDER,
    GraphMetrics,
    Layer,
    NodeKind,
    RepoGraph,
)
from vibecheck.graph.node_builder import (
    _timestamp,
    build_database_edges,
    build_env_edges,
    build_file_nodes,
    build_infra_nodes,
    build_node_id,
    build_route_nodes,
    build_service_edges,
)
from vibecheck.graph.overlay import apply_findings
from vibecheck.ignore import load_ignore_matcher
from vibecheck.models import Confidence, Finding


def _load_graph_index(
    target: Path | str | FileIndex,
    config: VibeCheckConfig | None,
) -> tuple[FileIndex, VibeCheckConfig, str]:
    if isinstance(target, FileIndex):
        resolved_config = config or load_config(target.root)
        return target, resolved_config, str(target.root)
    path = Path(target)
    config_root = path if path.is_dir() else path.parent
    resolved_config = config or load_config(config_root)
    file_target = None if path.is_dir() else path.name
    matcher = load_ignore_matcher(
        config_root, resolved_config, file_target=file_target
    )
    index = build_file_index(path, config=resolved_config, matcher=matcher)
    return index, resolved_config, str(target)


def build_graph(
    target: Path | str | FileIndex,
    config: VibeCheckConfig | None = None,
    findings: Sequence[Finding] = (),
) -> RepoGraph:
    """Build one deterministic, redacted RepoGraph from an indexed snapshot."""
    index, _resolved_config, target_label = _load_graph_index(target, config)
    python = collect_python_facts(index)
    routes = extract_routes(index, python_routes=python.routes)
    api_calls = extract_api_calls(index, python_calls=python.api_calls)
    python_imports = _sorted_imports(python.imports)
    js_imports = extract_js_imports(index)
    env_reads = extract_env_reads(index, python_reads=python.env_reads)
    service_calls = extract_service_calls(index, python_calls=python.service_calls)
    db_tables = extract_db_tables(index)
    db_queries = extract_db_queries(index, python_queries=python.queries)
    deploy_configs = extract_deploy_configs(index)
    ci_configs = extract_ci_configs(index)

    route_files = {route.file for route in routes}
    env_by_file: dict[str, list[str]] = defaultdict(list)
    for read in env_reads:
        if read.name not in env_by_file[read.file]:
            env_by_file[read.file].append(read.name)

    registry, file_node_ids = build_file_nodes(
        index, route_files, env_by_file, python_exports=python.exports
    )
    route_ids, route_edges = build_route_nodes(routes, registry, file_node_ids)
    import_edges, unresolved_imports = build_import_edges(
        index, python_imports, js_imports, file_node_ids
    )
    api_edges, unresolved_api_calls = build_api_call_edges(
        api_calls, route_ids, file_node_ids
    )
    raw_edges = [
        *route_edges,
        *import_edges,
        *api_edges,
        *build_env_edges(env_reads, registry, file_node_ids),
        *build_service_edges(service_calls, registry, file_node_ids),
        *build_database_edges(db_tables, db_queries, registry, file_node_ids),
    ]
    build_infra_nodes(deploy_configs, ci_configs, registry, file_node_ids)

    nodes = tuple(
        sorted(
            registry.nodes,
            key=lambda node: (NODE_KIND_ORDER[node.kind], node.id),
        )
    )
    edges = _dedupe_edges(raw_edges)
    layer_counts = Counter(node.layer.value for node in nodes)
    kind_counts = Counter(node.kind.value for node in nodes)
    confidence_counts = Counter(edge.confidence.value for edge in edges)
    warnings = tuple(canonical_graph_text(message) for message in index.warnings)
    incomplete = index.incomplete or bool(warnings)
    metrics = GraphMetrics(
        node_count=len(nodes),
        edge_count=len(edges),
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
        file_count=len({node.file for node in nodes if node.file}),
        unresolved_import_count=unresolved_imports,
        unresolved_api_call_count=unresolved_api_calls,
        incomplete=incomplete,
        warnings=warnings,
    )
    graph = RepoGraph(
        generated_at=_timestamp(),
        target=public_target_label(target_label),
        nodes=nodes,
        edges=edges,
        metrics=metrics,
        incomplete=incomplete,
    )
    if findings:
        graph = apply_findings(graph, findings)
    graph = compute_analytics(graph)
    graph = _with_clusters(graph)
    validate_graph(graph)
    return graph


__all__ = [
    "build_edge_id",
    "build_graph",
    "build_node_id",
    "validate_graph",
]
