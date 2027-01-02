"""Cross-ecosystem dependency edge extraction."""

from __future__ import annotations

import json
from collections.abc import Mapping

from vibecheck.filesystem import FileIndex, SourceFile
from vibecheck.graph.extractors.manifests.common import (
    _normalize_npm,
    _strip_quotes,
    _yaml_shape_is_valid,
)
from vibecheck.graph.extractors.manifests.javascript import (
    _package_name_from_node_modules,
)
from vibecheck.graph.extractors.manifests.models import DependencyEdge


def _package_lock_edges(source: SourceFile) -> list[DependencyEdge]:
    try:
        data = json.loads(source.text)
    except (json.JSONDecodeError, RecursionError):
        return []
    if not isinstance(data, Mapping):
        return []
    packages = data.get("packages")
    if not isinstance(packages, Mapping):
        return []
    edges: list[DependencyEdge] = []
    for raw_path, details in packages.items():
        if not isinstance(raw_path, str) or not isinstance(details, Mapping):
            continue
        dependencies = details.get("dependencies")
        if not isinstance(dependencies, Mapping):
            continue
        package_name = _package_name_from_node_modules(raw_path) or ""
        for raw_target in dependencies:
            if not isinstance(raw_target, str):
                continue
            target = _normalize_npm(raw_target)
            if not target:
                continue
            edges.append(
                DependencyEdge(
                    source=package_name,
                    target=target,
                    ecosystem="npm",
                    direct=package_name == "",
                    declared_in=source.relative,
                )
            )
    return edges


def _pnpm_importer_edges(source: SourceFile) -> list[DependencyEdge]:
    if not _yaml_shape_is_valid(source.text):
        return []
    edges: list[DependencyEdge] = []
    in_importers = False
    in_dependencies = False
    dependency_indent = -1
    for raw in source.text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        key = raw.strip()
        if indent == 0:
            in_importers = key.startswith("importers:")
            in_dependencies = False
            continue
        if not in_importers:
            continue
        if key in {
            "dependencies:",
            "devDependencies:",
            "optionalDependencies:",
        }:
            in_dependencies = True
            dependency_indent = indent
            continue
        if in_dependencies and indent <= dependency_indent:
            in_dependencies = False
        if not in_dependencies or indent != dependency_indent + 2:
            continue
        name = _normalize_npm(_strip_quotes(key.removesuffix(":")))
        if name:
            edges.append(
                DependencyEdge(
                    source="",
                    target=name,
                    ecosystem="npm",
                    direct=True,
                    declared_in=source.relative,
                )
            )
    return edges


def extract_dependency_edges(files: FileIndex) -> tuple[DependencyEdge, ...]:
    """Extract only explicit dependency lists from supported lockfiles."""
    edges: list[DependencyEdge] = []
    for source in files.all_files:
        name = source.path.name
        if name == "package-lock.json":
            edges.extend(_package_lock_edges(source))
        elif name == "pnpm-lock.yaml":
            edges.extend(_pnpm_importer_edges(source))
    return tuple(
        sorted(
            edges,
            key=lambda edge: (
                edge.declared_in,
                edge.source,
                edge.target,
                edge.ecosystem,
            ),
        )
    )
