"""Architecture production lens: cycles, oversized modules, and dead code."""

from __future__ import annotations

from pathlib import PurePosixPath

from vibecheck.filesystem import FileIndex
from vibecheck.graph.analytics import compute_degrees, detect_cycles
from vibecheck.graph.models import (
    EdgeKind,
    GraphNode,
    NodeKind,
    RepoGraph,
)
from vibecheck.lenses.registry import lens_finding
from vibecheck.models import Finding, normalize_relative_path

_CYCLE_CAP = 5
_RULE_CAP = 10
_FILE_KINDS = frozenset(
    {
        NodeKind.ENTRYPOINT,
        NodeKind.UI_PAGE,
        NodeKind.UI_COMPONENT,
        NodeKind.SERVICE_MODULE,
    }
)
_RUNTIME_SUFFIXES = frozenset(
    {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
)


def _cycle_line(graph: RepoGraph, cycle: tuple[str, ...]) -> int:
    if len(cycle) >= 2:
        first, second = cycle[0], cycle[1]
        matching = [
            edge
            for edge in graph.edges
            if edge.kind is EdgeKind.IMPORTS
            and edge.source == first
            and edge.target == second
        ]
        if matching:
            edge = min(matching, key=lambda item: (item.line or 1, item.id))
            return edge.line or 1
    nodes = set(cycle)
    lines = [
        edge.line or 1
        for edge in graph.edges
        if edge.kind is EdgeKind.IMPORTS
        and edge.source in nodes
        and edge.target in nodes
    ]
    return min(lines) if lines else 1


def _circular_findings(graph: RepoGraph) -> list[Finding]:
    cycles = graph.metrics.cycles or detect_cycles(graph)
    by_id = {node.id: node for node in graph.nodes}
    findings: list[Finding] = []
    for cycle in cycles[:_CYCLE_CAP]:
        if not cycle:
            continue
        first = by_id.get(cycle[0])
        file = first.file if first is not None else cycle[0].removeprefix("file:")
        line = _cycle_line(graph, cycle)
        findings.append(
            lens_finding(
                lens="architecture",
                rule="circular-dependency",
                file=file or None,
                line=line,
                symbol=" -> ".join(cycle),
                problem="these modules import each other in a cycle.",
            )
        )
    return findings


def _is_runtime_module(file: str) -> bool:
    normalized = normalize_relative_path(file) or ""
    if not normalized:
        return False
    lowered = normalized.lower()
    path = PurePosixPath(lowered)
    if path.name.endswith((".d.ts", ".d.mts", ".d.cts")):
        return False
    if path.suffix not in _RUNTIME_SUFFIXES:
        return False
    return not ("rules" in path.parts[:-1] and path.suffix != ".py")


def _god_module_findings(
    graph: RepoGraph, files: FileIndex | None
) -> list[Finding]:
    indegree, outdegree = compute_degrees(graph)
    sources = (
        {source.relative: source for source in files.all_files}
        if files is not None
        else {}
    )
    candidates: list[GraphNode] = []
    for node in graph.nodes:
        if node.kind not in _FILE_KINDS or not _is_runtime_module(node.file):
            continue
        degree = indegree.get(node.id, 0) + outdegree.get(node.id, 0)
        if files is None:
            oversized = len(node.exports) >= 25 or degree >= 25
        else:
            normalized = normalize_relative_path(node.file) or ""
            source = sources.get(normalized)
            loc = len(source.text.splitlines()) if source is not None else 0
            oversized = (
                loc >= 400
                or len(node.exports) >= 25
                or (degree >= 20 and loc >= 200)
            )
        if oversized:
            candidates.append(node)
    candidates.sort(key=lambda node: (node.file, node.id))
    return [
        lens_finding(
            lens="architecture",
            rule="god-module",
            file=node.file or None,
            line=1,
            problem="this module is oversized or has too many connections.",
        )
        for node in candidates[:_RULE_CAP]
    ]


def _orphan_findings(graph: RepoGraph) -> list[Finding]:
    by_id = {node.id: node for node in graph.nodes}
    findings: list[Finding] = []
    for node_id in graph.metrics.orphan_node_ids:
        node = by_id.get(node_id)
        if node is None or node.kind not in _FILE_KINDS:
            continue
        if not _is_runtime_module(node.file):
            continue
        findings.append(
            lens_finding(
                lens="architecture",
                rule="orphan-module",
                file=node.file or None,
                line=node.line,
                problem="this module is not imported or referenced by the application.",
            )
        )
        if len(findings) == _RULE_CAP:
            break
    return findings


def evaluate(
    graph: RepoGraph, *, files: FileIndex | None = None
) -> tuple[Finding, ...]:
    """Evaluate all architecture rules deterministically."""
    findings = [
        *_circular_findings(graph),
        *_god_module_findings(graph, files),
        *_orphan_findings(graph),
    ]
    return tuple(
        sorted(
            findings,
            key=lambda item: (
                item.file or "",
                item.line or 0,
                item.canonical_rule_id,
            ),
        )
    )


__all__ = ["evaluate"]
