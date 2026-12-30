"""Reliability production lens: timeouts, UI recovery, and health routes."""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from vibecheck.filesystem import FileIndex
from vibecheck.graph.models import EdgeKind, NodeKind, RepoGraph
from vibecheck.lenses.registry import lens_finding
from vibecheck.models import Finding

_RULE_CAP = 10
_HEALTH_ROUTE = re.compile(
    r"^/(?:health|healthz|_health|ready|readiness|live|liveness)$",
    re.IGNORECASE,
)


def _timeout_findings(graph: RepoGraph) -> list[Finding]:
    source_files = {node.id: node.file for node in graph.nodes}
    grouped: dict[tuple[str, str], tuple[int, str]] = {}
    for edge in graph.edges:
        if edge.kind is not EdgeKind.CALLS_EXTERNAL:
            continue
        if "timeout=none" not in edge.label.lower():
            continue
        file = edge.file or source_files.get(edge.source, "")
        service = edge.label.split("(", 1)[0].strip()
        if not service:
            service = edge.target.rsplit(":", 1)[-1]
        key = (file, service)
        line = edge.line if edge.line is not None and edge.line >= 1 else 1
        previous = grouped.get(key)
        if previous is None or (line, edge.target) < previous:
            grouped[key] = (line, edge.target)
    findings = [
        lens_finding(
            lens="reliability",
            rule="missing-outbound-timeout",
            file=file or None,
            line=line,
            symbol=service,
            problem="the outbound call does not set a timeout.",
        )
        for (file, service), (line, _target) in sorted(grouped.items())
    ]
    return findings[:_RULE_CAP]


def _is_next_error_path(file: str) -> bool:
    normalized = file.replace("\\", "/").lower()
    path = PurePosixPath(normalized)
    name = path.name
    parts = tuple(part for part in path.parts if part)
    if name.startswith("error.") and (
        (parts and parts[0] == "app")
        or (len(parts) >= 2 and parts[0] == "src" and parts[1] == "app")
    ):
        return True
    return name.startswith("_error.") and "pages" in parts


def _has_error_boundary(graph: RepoGraph, files: FileIndex | None) -> bool:
    if any(_is_next_error_path(node.file) for node in graph.nodes):
        return True
    if files is None:
        return False
    return any(
        _is_next_error_path(source.relative) or "ErrorBoundary" in source.text
        for source in files.all_files
    )


def _error_boundary_findings(
    graph: RepoGraph, files: FileIndex | None
) -> list[Finding]:
    pages = sorted(
        (node for node in graph.nodes if node.kind is NodeKind.UI_PAGE),
        key=lambda node: (node.file, node.id),
    )
    if len(pages) < 2 or _has_error_boundary(graph, files):
        return []
    first = pages[0]
    return [
        lens_finding(
            lens="reliability",
            rule="missing-error-boundary",
            file=first.file or None,
            line=1,
            problem="the multi-page UI has no error boundary.",
        )
    ]


def _healthcheck_findings(graph: RepoGraph) -> list[Finding]:
    routes = [node for node in graph.nodes if node.kind is NodeKind.API_ROUTE]
    infra = sorted(
        (node for node in graph.nodes if node.kind is NodeKind.INFRA_CONFIG),
        key=lambda node: (node.file, node.id),
    )
    if not routes or not infra:
        return []
    if any(_HEALTH_ROUTE.fullmatch(node.label.strip()) for node in routes):
        return []
    first = infra[0]
    return [
        lens_finding(
            lens="reliability",
            rule="missing-healthcheck",
            file=first.file or None,
            line=1,
            problem="the deployment exposes API routes but no health check route.",
        )
    ]


def evaluate(
    graph: RepoGraph, *, files: FileIndex | None = None
) -> tuple[Finding, ...]:
    """Evaluate the three reliability rules deterministically."""
    findings = [
        *_timeout_findings(graph),
        *_error_boundary_findings(graph, files),
        *_healthcheck_findings(graph),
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
