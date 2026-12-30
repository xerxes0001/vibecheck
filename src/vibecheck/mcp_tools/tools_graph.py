"""Architecture-map and trace MCP handlers."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from vibecheck.graph import RepoGraph, trace_flow
from vibecheck.graph.models import LAYER_ORDER
from vibecheck.mcp_tools.envelopes import _SEVERITY_RANK, _trim_map_payload
from vibecheck.mcp_tools.schemas import (
    _MAP_MAX_CLUSTERS,
    _MAP_MAX_FLOWS,
    _MAP_MAX_READING_ORDER,
    _MAP_MAX_TRACE_FINDINGS,
    _TOOLS,
)
from vibecheck.mcp_tools.service import (
    _config_root,
    _load_service_config,
    _run_map_bundle_service,
)
from vibecheck.mcp_tools.validation import (
    ServiceUnavailableError,
    ToolArgumentError,
    _require_existing_path,
)
from vibecheck.models import model_to_dict
from vibecheck.redaction import redact_payload


def _parse_mcp_lens(value: object) -> tuple[str, ...]:
    if value is None:
        return ()
    try:
        from vibecheck.lenses import parse_lens_selection
    except ImportError as error:
        raise ServiceUnavailableError("lens support is not available") from error
    try:
        return tuple(parse_lens_selection((str(value),)))
    except ValueError as error:
        raise ToolArgumentError(f"invalid lens selection: {error}") from error




def _finding_sort_key(finding: object) -> tuple[int, str]:
    rank = _SEVERITY_RANK.get(getattr(finding, "severity", None), 0)
    return (-rank, str(getattr(finding, "id", "")))


def _sorted_findings(findings: Sequence[object]) -> list[object]:
    return sorted(findings, key=_finding_sort_key)


def _effective_map_detail(requested: str, node_count: int, max_nodes: int) -> str:
    if requested == "auto":
        return "full" if node_count <= max_nodes else "clustered"
    return requested


def _node_degree_map(graph: RepoGraph) -> dict[str, int]:
    degrees: dict[str, int] = {}
    for edge in graph.edges:
        degrees[edge.source] = degrees.get(edge.source, 0) + 1
        degrees[edge.target] = degrees.get(edge.target, 0) + 1
    return degrees


def _select_map_nodes(
    graph: RepoGraph, *, max_nodes: int, detail: str
) -> list:
    if max_nodes <= 0:
        return []
    by_id = {node.id: node for node in graph.nodes}
    if detail != "clustered":
        ordered = sorted(
            graph.nodes,
            key=lambda node: (LAYER_ORDER.get(node.layer, 99), node.id),
        )
        return ordered[:max_nodes]
    degrees = _node_degree_map(graph)
    selected: list = []
    seen: set[str] = set()
    for cluster in graph.clusters:
        representative = cluster.representative
        if not representative:
            members = sorted(
                (member for member in cluster.members if member in by_id),
                key=lambda member: (-degrees.get(member, 0), member),
            )
            representative = members[0] if members else ""
        node = by_id.get(representative)
        if node is None or node.id in seen:
            continue
        selected.append(node)
        seen.add(node.id)
        if len(selected) >= max_nodes:
            return selected
    remaining = sorted(
        (node for node in graph.nodes if node.id not in seen),
        key=lambda node: (LAYER_ORDER.get(node.layer, 99), node.id),
    )
    selected.extend(remaining[: max_nodes - len(selected)])
    return selected











def _tool_map(arguments: Mapping[str, Any]) -> dict[str, Any]:
    target = _require_existing_path(arguments["path"])
    offline = bool(arguments["offline"])
    selected_lenses = _parse_mcp_lens(arguments.get("lens"))
    config = _load_service_config(_config_root(target), offline=offline)
    bundle = _run_map_bundle_service(
        target, config=config, lens_selection=selected_lenses
    )
    graph = getattr(bundle, "graph", None)
    if not isinstance(graph, RepoGraph):
        raise TypeError("map service returned an invalid graph")
    findings = tuple(getattr(bundle, "findings", ()) or ())
    max_nodes = int(arguments["max_nodes"])
    requested_detail = str(arguments["detail"])
    total_nodes = len(graph.nodes)
    detail = _effective_map_detail(requested_detail, total_nodes, max_nodes)
    nodes = _select_map_nodes(graph, max_nodes=max_nodes, detail=detail)
    shown_ids = {node.id for node in nodes}
    edges = [
        edge
        for edge in graph.edges
        if edge.source in shown_ids and edge.target in shown_ids
    ][: 2 * max_nodes]
    clusters = list(graph.clusters)[:_MAP_MAX_CLUSTERS]
    flows = list(graph.flows)[:_MAP_MAX_FLOWS]
    reading_order = list(graph.reading_order)[:_MAP_MAX_READING_ORDER]
    sorted_findings = _sorted_findings(findings)
    shown_findings = sorted_findings[:max_nodes]
    truncated = (
        len(nodes) < total_nodes
        or len(edges) < len(graph.edges)
        or len(clusters) < len(graph.clusters)
        or len(flows) < len(graph.flows)
        or len(reading_order) < len(graph.reading_order)
        or len(shown_findings) < len(sorted_findings)
    )
    payload: dict[str, Any] = {
        "schema_version": graph.schema_version,
        "generated_at": graph.generated_at,
        "target": graph.target,
        "detail": detail,
        "nodes": [model_to_dict(node) for node in nodes],
        "node_count": total_nodes,
        "truncated": truncated,
        "truncation": {
            "shown": len(nodes),
            "total": total_nodes,
            "max_nodes": max_nodes,
            "omitted_nodes": max(0, total_nodes - len(nodes)),
        },
        "edges": [model_to_dict(edge) for edge in edges],
        "edge_count": len(graph.edges),
        "clusters": [model_to_dict(cluster) for cluster in clusters],
        "flows": [model_to_dict(flow) for flow in flows],
        "flow_count": len(graph.flows),
        "reading_order": [model_to_dict(step) for step in reading_order],
        "metrics": model_to_dict(graph.metrics),
        "lens_scorecards": [
            model_to_dict(scorecard) for scorecard in graph.lens_scorecards
        ],
        "findings": [model_to_dict(finding) for finding in shown_findings],
        "incomplete": bool(graph.incomplete),
    }
    redacted = redact_payload(payload)
    if not isinstance(redacted, dict):
        raise TypeError("map payload serialization failed")
    return _trim_map_payload(redacted)


def _tool_trace_flow(arguments: Mapping[str, Any]) -> dict[str, Any]:
    target = _require_existing_path(arguments["path"])
    query = str(arguments["target"])
    config = _load_service_config(
        _config_root(target), offline=bool(arguments["offline"])
    )
    bundle = _run_map_bundle_service(target, config=config, lens_selection=())
    graph = getattr(bundle, "graph", None)
    if not isinstance(graph, RepoGraph):
        raise TypeError("map service returned an invalid graph")
    result = trace_flow(graph, query)
    payload: dict[str, Any] = {
        "schema_version": graph.schema_version,
        "generated_at": graph.generated_at,
        "target": None,
        "matches": result.match_count,
        "upstream": [],
        "downstream": [],
        "flows": [],
        "edges": [],
        "env": [],
        "external_services": [],
        "db_tables": [],
        "findings": [],
        "truncated": bool(result.truncated),
        "incomplete": bool(graph.incomplete),
    }
    if result.node is None:
        redacted = redact_payload(payload)
        if not isinstance(redacted, dict):
            raise TypeError("trace payload serialization failed")
        return redacted
    node = result.node
    payload["target"] = {
        "query": result.query,
        "node_id": node.id,
        "kind": node.kind.value,
        "layer": node.layer.value,
        "label": node.label,
        "file": node.file,
        "line": node.line,
        "role_summary": node.role_summary,
        "cluster": node.cluster,
    }
    payload["upstream"] = [
        {
            "node_id": neighbor.node_id,
            "depth": neighbor.depth,
            "via_kind": neighbor.via_kind,
        }
        for neighbor in result.upstream
    ]
    payload["downstream"] = [
        {
            "node_id": neighbor.node_id,
            "depth": neighbor.depth,
            "via_kind": neighbor.via_kind,
        }
        for neighbor in result.downstream
    ]
    payload["flows"] = [model_to_dict(flow) for flow in result.flows]
    edges_by_id = {edge.id: edge for edge in graph.edges}
    payload["edges"] = [
        model_to_dict(edges_by_id[edge_id])
        for edge_id in result.edge_ids
        if edge_id in edges_by_id
    ]
    payload["env"] = list(result.env)
    payload["external_services"] = list(result.external_services)
    payload["db_tables"] = list(result.db_tables)
    nodes_by_id = {item.id: item for item in graph.nodes}
    included_ids = {node.id}
    included_ids.update(item.node_id for item in result.upstream)
    included_ids.update(item.node_id for item in result.downstream)
    traced_files = {
        nodes_by_id[node_id].file
        for node_id in included_ids
        if node_id in nodes_by_id and nodes_by_id[node_id].file
    }
    finding_ids: set[str] = set()
    for node_id in included_ids:
        item = nodes_by_id.get(node_id)
        if item is not None:
            finding_ids.update(item.finding_ids)
    all_findings = tuple(getattr(bundle, "findings", ()) or ())
    relevant = [
        finding
        for finding in all_findings
        if getattr(finding, "id", "") in finding_ids
        or getattr(finding, "file", None) in traced_files
    ]
    ordered_findings = _sorted_findings(relevant)
    payload["findings"] = [
        model_to_dict(finding)
        for finding in ordered_findings[:_MAP_MAX_TRACE_FINDINGS]
    ]
    if len(ordered_findings) > _MAP_MAX_TRACE_FINDINGS:
        payload["truncated"] = True
    redacted = redact_payload(payload)
    if not isinstance(redacted, dict):
        raise TypeError("trace payload serialization failed")
    return redacted


TOOL_SPECS = tuple(tool for tool in _TOOLS if tool["name"] in {"vibecheck_map", "vibecheck_trace_flow"})
HANDLERS = {
    "vibecheck_map": _tool_map,
    "vibecheck_trace_flow": _tool_trace_flow,
}
