"""Deterministic newcomer reading-order selection."""

from __future__ import annotations

from collections import Counter, defaultdict

from vibecheck.graph.canonical import canonical_graph_text
from vibecheck.graph.cycles import _FILE_KINDS
from vibecheck.graph.hotspots import _skip_reading_order, compute_degrees
from vibecheck.graph.models import (
    READING_ORDER_LIMIT,
    EdgeKind,
    GraphNode,
    NodeKind,
    ReadingStep,
    RepoGraph,
)
from vibecheck.models import Severity


def _reading_symbol(node: GraphNode) -> str:
    """Prefer the Python launcher, then public function- or class-like names."""
    if (
        node.kind is NodeKind.ENTRYPOINT
        and node.file.endswith(".py")
        and "main" in node.exports
    ):
        return "main"

    # Exports carry names only. Prefer even private helpers to constants or
    # module metadata, preserving the graph's export order within each tier.
    return min(
        (name for name in node.exports if name and name != "__all__"),
        key=lambda name: (name.isupper() or name.startswith("__"), name.startswith("_")),
        default="",
    )


def select_reading_order(
    graph: RepoGraph,
    *,
    limit: int = READING_ORDER_LIMIT,
) -> tuple[ReadingStep, ...]:
    """Choose deterministic, fully explained files for a newcomer to read."""
    indegree, outdegree = compute_degrees(graph)
    route_counts = Counter(
        node.file for node in graph.nodes if node.kind is NodeKind.API_ROUTE
    )
    outgoing = defaultdict(list)
    for edge in graph.edges:
        outgoing[edge.source].append(edge)

    candidates: list[tuple[int, GraphNode, tuple[str, ...], int, int, int]] = []
    for node in graph.nodes:
        if node.kind not in _FILE_KINDS or _skip_reading_order(node):
            continue
        score = 0
        reasons: list[str] = []
        if node.kind is NodeKind.ENTRYPOINT:
            score += 50
            reasons.append("entrypoint")
        route_count = route_counts.get(node.file, 0)
        if route_count:
            score += 30
            reasons.append(f"defines {route_count} API routes")
        external_count = sum(
            1
            for edge in outgoing[node.id]
            if edge.kind is EdgeKind.CALLS_EXTERNAL
        )
        if external_count:
            score += min(external_count, 3) * 5
            reasons.append(f"calls {external_count} external services")
        table_count = sum(
            1 for edge in outgoing[node.id] if edge.kind is EdgeKind.QUERIES_TABLE
        )
        if table_count:
            score += min(table_count, 3) * 5
            reasons.append(f"queries {table_count} tables")
        env_count = sum(
            1 for edge in outgoing[node.id] if edge.kind is EdgeKind.READS_ENV
        )
        if env_count:
            score += min(env_count, 3) * 4
            reasons.append(f"reads {env_count} env variables")
        fan_in = indegree[node.id]
        if fan_in:
            score += min(fan_in, 5) * 5
            reasons.append(f"fan-in {fan_in}")
        fan_out = outdegree[node.id]
        if fan_out:
            score += min(fan_out, 5) * 2
            reasons.append(f"fan-out {fan_out}")
        fix_now = node.finding_counts.get("fix_now", 0)
        fix_soon = node.finding_counts.get("fix_soon", 0)
        minor = node.finding_counts.get("minor", 0)
        if fix_now or node.max_severity is Severity.FIX_NOW:
            score += 40
            reasons.append("fix_now finding")
        if fix_soon or node.max_severity is Severity.FIX_SOON:
            score += 15
            reasons.append("fix_soon finding")
        if minor or node.max_severity is Severity.MINOR:
            score += 5
            reasons.append("minor finding")
        if node.kind is NodeKind.UI_PAGE:
            score += 20
            reasons.append("ui page")
        elif node.kind is NodeKind.UI_COMPONENT:
            score += 10
            reasons.append("ui component")
        if node.exports:
            score += 5
        candidates.append((score, node, tuple(reasons), fan_in, fan_out, route_count))

    candidates.sort(key=lambda item: (-item[0], item[1].file, item[1].id))
    if any(item[0] > 0 for item in candidates):
        candidates = [item for item in candidates if item[0] > 0]
    chosen = candidates[:limit]
    ranks = {
        item[1].id: rank
        for rank, item in enumerate(chosen, start=1)
    }
    steps: list[ReadingStep] = []
    for rank, (score, node, reasons, _fan_in, _fan_out, _route_count) in enumerate(
        chosen, start=1
    ):
        dependencies = sorted(
            {
                edge.target
                for edge in outgoing[node.id]
                if edge.kind is EdgeKind.IMPORTS
                and edge.target in ranks
                and ranks[edge.target] < rank
            }
        )
        steps.append(
            ReadingStep(
                rank=rank,
                node_id=node.id,
                file=canonical_graph_text(node.file),
                symbol=canonical_graph_text(_reading_symbol(node)),
                title=canonical_graph_text(node.label),
                score=score,
                reasons=reasons,
                depends_on=tuple(dependencies),
            )
        )
    return tuple(steps)
