"""Finding and lens-scorecard overlays for RepoGraph."""

from __future__ import annotations

import dataclasses
from collections import defaultdict
from collections.abc import Sequence

from vibecheck.graph.canonical import canonical_graph_text
from vibecheck.graph.clustering import _with_clusters
from vibecheck.graph.models import (
    DEFAULT_FINDING_COUNTS,
    GraphNode,
    LensScorecard,
    RepoGraph,
    RequestFlow,
)
from vibecheck.models import Finding, Severity, normalize_relative_path

_SEVERITY_RANK = {
    Severity.FIX_NOW: 3,
    Severity.FIX_SOON: 2,
    Severity.MINOR: 1,
}


def _matching_nodes(graph: RepoGraph, finding: Finding) -> tuple[GraphNode, ...]:
    file = canonical_graph_text(normalize_relative_path(finding.file) or "")
    if not file:
        return ()
    candidates = [node for node in graph.nodes if node.file == file]
    if not candidates:
        return ()
    if finding.line is not None:
        exact_line = [node for node in candidates if node.line == finding.line]
        if exact_line:
            return tuple(exact_line)
    if finding.symbol:
        symbol = canonical_graph_text(finding.symbol)
        symbol_matches = [
            node
            for node in candidates
            if symbol in node.exports
            or node.label == symbol
            or node.id == symbol
        ]
        if symbol_matches:
            return tuple(symbol_matches)
    file_nodes = [node for node in candidates if node.line is None]
    if file_nodes:
        return tuple(file_nodes)
    return (candidates[0],)


def _node_severity(
    findings: Sequence[Finding],
) -> Severity | None:
    if not findings:
        return None
    return max(
        (finding.severity for finding in findings),
        key=lambda severity: _SEVERITY_RANK[severity],
    )


def _flow_with_risk(
    flow: RequestFlow,
    nodes_by_id: dict[str, GraphNode],
) -> RequestFlow:
    findings_ids: set[str] = set()
    severities: list[tuple[Severity, GraphNode]] = []
    for node_id in flow.steps:
        node = nodes_by_id.get(node_id)
        if node is None:
            continue
        findings_ids.update(node.finding_ids)
        if node.max_severity is not None:
            severities.append((node.max_severity, node))
    if not severities:
        return dataclasses.replace(
            flow,
            risk=None,
            risk_reason="",
            finding_ids=(),
        )
    severity, node = max(
        severities,
        key=lambda item: (_SEVERITY_RANK[item[0]], item[1].file, item[1].id),
    )
    return dataclasses.replace(
        flow,
        risk=severity,
        risk_reason=canonical_graph_text(
            f"{severity.value} finding in {node.file or node.id}"
        ),
        finding_ids=tuple(sorted(findings_ids)),
    )


def apply_findings(
    graph: RepoGraph,
    findings: Sequence[Finding],
) -> RepoGraph:
    """Attach scan/lens findings to matching nodes, clusters, and flows."""
    by_node: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        for node in _matching_nodes(graph, finding):
            by_node[node.id].append(finding)

    new_nodes: list[GraphNode] = []
    for node in graph.nodes:
        matched = by_node.get(node.id, [])
        finding_ids = {
            canonical_graph_text(item) for item in node.finding_ids
        }
        counts = {
            key: node.finding_counts.get(key, 0)
            for key in DEFAULT_FINDING_COUNTS
        }
        max_severity = node.max_severity
        for finding in matched:
            finding_id = canonical_graph_text(finding.id)
            if finding_id in finding_ids:
                continue
            finding_ids.add(finding_id)
            counts[finding.severity.value] = (
                counts.get(finding.severity.value, 0) + 1
            )
            if max_severity is None or _SEVERITY_RANK[finding.severity] > _SEVERITY_RANK[
                max_severity
            ]:
                max_severity = finding.severity
        new_nodes.append(
            dataclasses.replace(
                node,
                finding_ids=tuple(sorted(finding_ids)),
                max_severity=max_severity,
                finding_counts=counts,
            )
        )

    nodes_by_id = {node.id: node for node in new_nodes}
    flows = tuple(
        _flow_with_risk(flow, nodes_by_id) for flow in graph.flows
    )
    updated = dataclasses.replace(
        graph,
        nodes=tuple(new_nodes),
        flows=flows,
    )
    return _with_clusters(updated)


def apply_lens_scorecards(
    graph: RepoGraph,
    scorecards: Sequence[LensScorecard],
) -> RepoGraph:
    """Replace the graph's ordered lens scorecard tuple."""
    canonical = tuple(
        dataclasses.replace(
            scorecard,
            lens=canonical_graph_text(scorecard.lens),
            title=canonical_graph_text(scorecard.title),
            rationale=canonical_graph_text(scorecard.rationale),
            top_rules=tuple(
                canonical_graph_text(rule) for rule in scorecard.top_rules
            ),
        )
        for scorecard in scorecards
    )
    return dataclasses.replace(
        graph,
        lens_scorecards=canonical,
    )


__all__ = [
    "apply_findings",
    "apply_lens_scorecards",
]
