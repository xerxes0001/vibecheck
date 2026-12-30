"""Deterministic graph edge IDs, deduplication, and route linking."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

from vibecheck.filesystem import FileIndex
from vibecheck.graph.canonical import canonical_graph_text
from vibecheck.graph.extractors.js_imports import resolve_js_import
from vibecheck.graph.extractors.python import resolve_python_import
from vibecheck.graph.models import (
    EDGE_KIND_ORDER,
    EDGE_LABEL_MAX,
    EdgeKind,
    GraphEdge,
)
from vibecheck.models import Confidence, normalize_relative_path

_ROUTE_PATH_PARAM = re.compile(r"\{[^}]+\}")
def build_edge_id(source: str, kind: EdgeKind, target: str) -> str:
    """Return the deterministic ID for a graph edge."""
    canonical_source = canonical_graph_text(source)
    canonical_target = canonical_graph_text(target)
    return f"e:{canonical_source}|{kind.value}|{canonical_target}"

def _confidence_rank(confidence: Confidence) -> int:
    return {Confidence.HIGH: 3, Confidence.MEDIUM: 2, Confidence.LOW: 1}[confidence]


def _dedupe_edges(edges: Sequence[GraphEdge]) -> tuple[GraphEdge, ...]:
    chosen: dict[str, GraphEdge] = {}
    for edge in edges:
        previous = chosen.get(edge.id)
        if previous is None:
            chosen[edge.id] = edge
            continue
        candidate_key = (
            _confidence_rank(edge.confidence),
            -(edge.line or 0),
        )
        previous_key = (
            _confidence_rank(previous.confidence),
            -(previous.line or 0),
        )
        if candidate_key > previous_key or (
            candidate_key == previous_key
            and (edge.file, edge.line or 0, edge.label)
            < (previous.file, previous.line or 0, previous.label)
        ):
            chosen[edge.id] = edge
    return tuple(
        sorted(
            chosen.values(),
            key=lambda edge: (
                edge.source,
                EDGE_KIND_ORDER[edge.kind],
                edge.target,
            ),
        )
    )


def _route_match_key(path: str) -> str:
    return _ROUTE_PATH_PARAM.sub("{}", path)


def _resolve_route(path: str, route_ids: Mapping[str, list[str]]) -> str | None:
    exact = route_ids.get(path)
    if exact:
        return exact[0]
    canonical = route_ids.get(_route_match_key(path))
    if canonical:
        return canonical[0]
    for route_path, ids in sorted(route_ids.items()):
        if route_path.endswith("*") and path.startswith(route_path[:-1]):
            return ids[0]
    return None


def build_import_edges(
    index: FileIndex,
    python_imports: Sequence[object],
    js_imports: Sequence[object],
    file_node_ids: dict[str, str],
) -> tuple[list[GraphEdge], int]:
    raw_edges: list[GraphEdge] = []
    unresolved = 0
    for ref, resolver in (
        *((ref, resolve_python_import) for ref in python_imports),
        *((ref, resolve_js_import) for ref in js_imports),
    ):
        resolved = resolver(ref, index)
        if resolved is None:
            unresolved += 1
            continue
        source_id = file_node_ids.get(ref.file)
        target_id = file_node_ids.get(resolved)
        if source_id is None or target_id is None:
            unresolved += 1
            continue
        raw_edges.append(
            GraphEdge(
                id=build_edge_id(source_id, EdgeKind.IMPORTS, target_id),
                source=source_id,
                target=target_id,
                kind=EdgeKind.IMPORTS,
                confidence=Confidence.HIGH,
                label=canonical_graph_text(ref.specifier or ref.module, limit=EDGE_LABEL_MAX),
                file=canonical_graph_text(normalize_relative_path(ref.file) or ""),
                line=ref.line,
            )
        )
    return raw_edges, unresolved


def build_api_call_edges(
    api_calls: Sequence[object],
    route_ids: Mapping[str, list[str]],
    file_node_ids: dict[str, str],
) -> tuple[list[GraphEdge], int]:
    raw_edges: list[GraphEdge] = []
    unresolved = 0
    for call in api_calls:
        target_id = _resolve_route(call.path, route_ids)
        source_id = file_node_ids.get(call.file)
        if target_id is None or source_id is None:
            unresolved += 1
            continue
        raw_edges.append(
            GraphEdge(
                id=build_edge_id(source_id, EdgeKind.CALLS_API, target_id),
                source=source_id,
                target=target_id,
                kind=EdgeKind.CALLS_API,
                confidence=call.confidence,
                label=canonical_graph_text(
                    f"{call.method} {call.path}", limit=EDGE_LABEL_MAX
                ),
                file=canonical_graph_text(normalize_relative_path(call.file) or ""),
                line=call.line,
            )
        )
    return raw_edges, unresolved

