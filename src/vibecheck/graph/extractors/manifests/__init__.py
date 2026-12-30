"""Structured, bounded parsers for project dependency manifests."""

from __future__ import annotations

from vibecheck.filesystem import FileIndex
from vibecheck.graph.extractors.manifests.common import (
    SUPPORTED_MANIFESTS,
    _add_warning,
    _bun_version,
    _is_requirements_manifest,
    _is_supported_manifest,
    _line_for,
    _normalize_npm,
    _normalize_pypi,
    _read_json_object,
    _strip_jsonc,
    _strip_quotes,
    _yaml_shape_is_valid,
    record_file_warning,
)
from vibecheck.graph.extractors.manifests.edges import extract_dependency_edges
from vibecheck.graph.extractors.manifests.javascript import (
    _npm_dependencies,
    _package_name_from_node_modules,
    _parse_bun_lock,
    _parse_package_json,
    _parse_package_lock,
    _parse_pnpm_lock,
    _parse_yarn_lock,
    _yarn_header_name,
)
from vibecheck.graph.extractors.manifests.models import DependencyEdge, PackageSpec
from vibecheck.graph.extractors.manifests.python import (
    _parse_poetry_lock,
    _parse_pyproject,
    _parse_requirement,
    _parse_requirements,
    _parse_uv_lock,
    _requirement_from_poetry_value,
)


def parse_manifests(files: FileIndex) -> tuple[PackageSpec, ...]:
    """Parse every supported manifest in the snapshot, deterministically."""
    sources = [
        source
        for source in files.all_files
        if _is_supported_manifest(source.path.name)
    ]
    sources.sort(key=lambda source: source.relative)

    parsed: list[PackageSpec] = []
    pypi_direct: set[str] = set()
    npm_direct: dict[str, str] = {}

    for source in sources:
        name = source.path.name
        if _is_requirements_manifest(name):
            specs = _parse_requirements(source)
            parsed.extend(specs)
            pypi_direct.update(spec.name for spec in specs)
        elif name == "pyproject.toml":
            specs = _parse_pyproject(files, source)
            parsed.extend(specs)
            pypi_direct.update(spec.name for spec in specs)
        elif name == "package.json":
            specs = _parse_package_json(files, source)
            parsed.extend(specs)
            npm_direct.update({spec.name: spec.version_spec for spec in specs})

    for source in sources:
        name = source.path.name
        if name == "uv.lock":
            parsed.extend(_parse_uv_lock(files, source, pypi_direct))
        elif name == "poetry.lock":
            parsed.extend(_parse_poetry_lock(files, source, pypi_direct))
        elif name == "package-lock.json":
            parsed.extend(_parse_package_lock(files, source, npm_direct))
        elif name == "pnpm-lock.yaml":
            parsed.extend(_parse_pnpm_lock(files, source, npm_direct))
        elif name == "yarn.lock":
            parsed.extend(_parse_yarn_lock(source, npm_direct))
        elif name == "bun.lock":
            parsed.extend(_parse_bun_lock(files, source, npm_direct))

    return tuple(
        sorted(
            parsed,
            key=lambda spec: (
                spec.ecosystem,
                spec.name,
                spec.declared_in,
                spec.line if spec.line is not None else 0,
            ),
        )
    )


def declared_package_names(
    files: FileIndex, *, ecosystem: str | None = None
) -> frozenset[str]:
    """Return normalized package names declared by indexed manifests."""
    from vibecheck.graph.extractors.manifests import parse_manifests

    wanted = ecosystem.lower() if ecosystem is not None else None
    names: set[str] = set()
    for spec in parse_manifests(files):
        if wanted is not None and spec.ecosystem != wanted:
            continue
        if spec.ecosystem == "pypi":
            names.add(_normalize_pypi(spec.name))
        elif spec.ecosystem == "npm":
            names.add(_normalize_npm(spec.name))
        else:
            names.add(spec.name)
    return frozenset(names)


__all__ = [
    "SUPPORTED_MANIFESTS",
    "DependencyEdge",
    "PackageSpec",
    "_add_warning",
    "_bun_version",
    "_is_requirements_manifest",
    "_is_supported_manifest",
    "_line_for",
    "_normalize_npm",
    "_normalize_pypi",
    "_npm_dependencies",
    "_package_name_from_node_modules",
    "_parse_bun_lock",
    "_parse_package_json",
    "_parse_package_lock",
    "_parse_pnpm_lock",
    "_parse_poetry_lock",
    "_parse_pyproject",
    "_parse_requirement",
    "_parse_requirements",
    "_parse_uv_lock",
    "_parse_yarn_lock",
    "_read_json_object",
    "_requirement_from_poetry_value",
    "_strip_jsonc",
    "_strip_quotes",
    "_yaml_shape_is_valid",
    "_yarn_header_name",
    "declared_package_names",
    "extract_dependency_edges",
    "parse_manifests",
    "record_file_warning",
]
