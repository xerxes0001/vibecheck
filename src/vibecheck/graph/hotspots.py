"""Degree maps, orphan detection, and hotspot ranking."""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import PurePosixPath

from vibecheck.graph.canonical import canonical_graph_text
from vibecheck.graph.cycles import _FILE_KINDS
from vibecheck.graph.models import (
    HOTSPOT_LIMIT,
    DegreeHotspot,
    GraphNode,
    NodeKind,
    RepoGraph,
)

_TEST_PATH = re.compile(
    r"(?:^|/)(?:tests?|__tests__)/|(?:^|/)test_[^/]+\.py$|_test\.py$|"
    r"\.(?:test|spec)\.[^/]+$"
)
_CONFIG_PATH = re.compile(
    r"(?:^|/)(?:vite|next|eslint|prettier)\.config\.|"
    r"(?:^|/)tsconfig[^/]*\.json$|(?:^|/)(?:vibecheck\.toml|pyproject\.toml|"
    r"package\.json)$|(?:^|/)\.sun"
)
_ORPHAN_EXCLUDED_DIRS = {
    ".github",
    "scripts",
    "docs",
    "migrations",
}
_ORPHAN_NEXT_PATTERNS = (
    "pages/_app.",
    "pages/_document.",
    "pages/api/",
    "app/layout.",
    "app/error.",
    "app/loading.",
    "app/not-found.",
    "app/page.",
    "middleware.",
    "instrumentation.",
)


def compute_degrees(
    graph: RepoGraph,
) -> tuple[Mapping[str, int], Mapping[str, int]]:
    """Return deterministic in-degree and out-degree maps for every node."""
    indegree = {node.id: 0 for node in graph.nodes}
    outdegree = {node.id: 0 for node in graph.nodes}
    for edge in graph.edges:
        if edge.source in outdegree:
            outdegree[edge.source] += 1
        if edge.target in indegree:
            indegree[edge.target] += 1
    return indegree, outdegree

def _is_orphan_excluded(file: str, kind: NodeKind) -> bool:
    if kind is NodeKind.ENTRYPOINT:
        return True
    normalized = file.replace("\\", "/").strip("/")
    if not normalized:
        return True
    path = PurePosixPath(normalized)
    name = path.name.lower()
    lowered = normalized.lower()
    if name.startswith("."):
        return True
    if name in {
        "main.py",
        "app.py",
        "server.py",
        "index.html",
        "index.htm",
        "index.js",
        "index.ts",
        "index.jsx",
        "index.tsx",
        "__init__.py",
        "__main__.py",
        "license",
        "notice",
    }:
        return True
    if name.endswith((".d.ts", ".d.mts", ".d.cts")):
        return True
    if path.suffix.lower() in {
        ".cfg",
        ".conf",
        ".css",
        ".csv",
        ".htm",
        ".html",
        ".ini",
        ".json",
        ".lock",
        ".map",
        ".md",
        ".rst",
        ".sass",
        ".scss",
        ".svg",
        ".toml",
        ".txt",
        ".yaml",
        ".yml",
    }:
        return True
    if _TEST_PATH.search(lowered) or _CONFIG_PATH.search(lowered):
        return True
    if any(part in _ORPHAN_EXCLUDED_DIRS for part in path.parts):
        return True
    if any(pattern in lowered for pattern in _ORPHAN_NEXT_PATTERNS):
        return True
    return lowered.startswith(("supabase/migrations/",))


def find_orphans(
    graph: RepoGraph,
    files: object | None = None,
) -> tuple[str, ...]:
    """Return unconnected file nodes after convention exclusions."""
    _ = files
    incident: set[str] = set()
    for edge in graph.edges:
        incident.add(edge.source)
        incident.add(edge.target)
    orphans = [
        node.id
        for node in graph.nodes
        if node.kind in _FILE_KINDS
        and node.id not in incident
        and not _is_orphan_excluded(node.file, node.kind)
    ]
    return tuple(sorted(orphans))


def _top_hotspots(
    degree_map: Mapping[str, int],
    nodes_by_id: Mapping[str, GraphNode],
) -> tuple[DegreeHotspot, ...]:
    ranked = sorted(
        (
            DegreeHotspot(
                node_id=node_id,
                label=canonical_graph_text(nodes_by_id[node_id].label),
                layer=nodes_by_id[node_id].layer,
                degree=degree,
            )
            for node_id, degree in degree_map.items()
            if degree > 0
        ),
        key=lambda hotspot: (-hotspot.degree, hotspot.node_id),
    )
    return tuple(ranked[:HOTSPOT_LIMIT])


def _skip_reading_order(node: GraphNode) -> bool:
    path = PurePosixPath(node.file.replace("\\", "/"))
    lowered = node.file.lower()
    if _TEST_PATH.search(lowered) or _CONFIG_PATH.search(lowered):
        return True
    return any(
        part in {"node_modules", "vendor", ".git", "dist", "build", ".venv"}
        for part in path.parts
    )

