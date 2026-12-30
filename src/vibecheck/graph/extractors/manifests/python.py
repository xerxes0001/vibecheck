"""Python manifest parsers for requirements, pyproject, uv, and Poetry."""

from __future__ import annotations

import tomllib
from collections.abc import Mapping

from vibecheck.filesystem import FileIndex, SourceFile
from vibecheck.graph.extractors.manifests.common import (
    _COMMENT_SPLIT,
    _REQUIREMENT,
    _add_warning,
    _line_for,
    _normalize_pypi,
)
from vibecheck.graph.extractors.manifests.models import PackageSpec


def _parse_requirement(
    raw: str, *, declared_in: str, line: int | None
) -> PackageSpec | None:
    value = raw.strip()
    if not value or value.startswith(("#", "-", "--")):
        return None
    value = _COMMENT_SPLIT.sub("", value).strip()
    if not value or "://" in value or value.startswith((".", "/", "~")):
        return None
    if ";" in value:
        value = value.split(";", 1)[0].strip()
    match = _REQUIREMENT.match(value)
    if match is None:
        return None
    name = _normalize_pypi(match.group(1))
    if not name:
        return None
    version_spec = match.group(2).strip()
    if version_spec.startswith("@"):
        version_spec = version_spec[1:].strip()
    return PackageSpec(
        name=name,
        ecosystem="pypi",
        version_spec=version_spec,
        declared_in=declared_in,
        line=line,
        direct=True,
    )


def _parse_requirements(source: SourceFile) -> list[PackageSpec]:
    specs: list[PackageSpec] = []
    for number, raw in enumerate(source.text.splitlines(), start=1):
        spec = _parse_requirement(raw, declared_in=source.relative, line=number)
        if spec is not None:
            specs.append(spec)
    return specs


def _requirement_from_poetry_value(
    name: str,
    value: object,
    *,
    declared_in: str,
    line: int | None,
) -> PackageSpec | None:
    normalized = _normalize_pypi(name)
    if normalized == "python":
        return None
    if isinstance(value, str):
        version_spec = value
    elif isinstance(value, Mapping):
        raw_version = value.get("version", "")
        version_spec = raw_version if isinstance(raw_version, str) else ""
    else:
        return None
    return PackageSpec(
        name=normalized,
        ecosystem="pypi",
        version_spec=version_spec,
        declared_in=declared_in,
        line=line,
        direct=True,
    )


def _parse_pyproject(files: FileIndex, source: SourceFile) -> list[PackageSpec]:
    try:
        data = tomllib.loads(source.text)
    except tomllib.TOMLDecodeError:
        _add_warning(files, f"could not parse {source.relative}")
        return []

    specs: list[PackageSpec] = []

    def add_string(raw: str) -> None:
        match = _REQUIREMENT.match(raw.strip())
        if match is None:
            return
        line = _line_for(source.text, match.group(1))
        spec = _parse_requirement(
            raw, declared_in=source.relative, line=line
        )
        if spec is not None:
            specs.append(spec)

    project = data.get("project")
    if isinstance(project, Mapping):
        dependencies = project.get("dependencies")
        if isinstance(dependencies, list):
            for raw in dependencies:
                if isinstance(raw, str):
                    add_string(raw)
        optional = project.get("optional-dependencies")
        if isinstance(optional, Mapping):
            for values in optional.values():
                if isinstance(values, list):
                    for raw in values:
                        if isinstance(raw, str):
                            add_string(raw)

    dependency_groups = data.get("dependency-groups")
    if isinstance(dependency_groups, Mapping):
        for values in dependency_groups.values():
            if isinstance(values, list):
                for raw in values:
                    if isinstance(raw, str):
                        add_string(raw)

    tool = data.get("tool")
    poetry = tool.get("poetry") if isinstance(tool, Mapping) else None
    if isinstance(poetry, Mapping):
        sections: list[object] = [
            poetry.get("dependencies"),
            poetry.get("dev-dependencies"),
        ]
        groups = poetry.get("group")
        if isinstance(groups, Mapping):
            for group in groups.values():
                if isinstance(group, Mapping):
                    sections.append(group.get("dependencies"))
        for section in sections:
            if not isinstance(section, Mapping):
                continue
            for name, value in section.items():
                if not isinstance(name, str):
                    continue
                spec = _requirement_from_poetry_value(
                    name,
                    value,
                    declared_in=source.relative,
                    line=_line_for(source.text, name),
                )
                if spec is not None:
                    specs.append(spec)
    return specs


def _parse_uv_lock(
    files: FileIndex,
    source: SourceFile,
    direct_hints: set[str],
) -> list[PackageSpec]:
    try:
        data = tomllib.loads(source.text)
    except tomllib.TOMLDecodeError:
        _add_warning(files, f"could not parse {source.relative}")
        return []
    packages = data.get("package")
    if not isinstance(packages, list):
        return []

    specs: list[PackageSpec] = []
    seen: set[str] = set()
    for package in packages:
        if not isinstance(package, Mapping):
            continue
        raw_name = package.get("name")
        if not isinstance(raw_name, str) or not raw_name:
            continue
        dependency_source = package.get("source")
        if (
            isinstance(dependency_source, Mapping)
            and dependency_source.get("editable") == "."
        ):
            continue
        name = _normalize_pypi(raw_name)
        if name in seen:
            continue
        seen.add(name)
        version = package.get("version", "")
        specs.append(
            PackageSpec(
                name=name,
                ecosystem="pypi",
                version_spec=version if isinstance(version, str) else "",
                declared_in=source.relative,
                line=_line_for(source.text, raw_name),
                direct=name in direct_hints,
            )
        )
    return specs


def _parse_poetry_lock(
    files: FileIndex,
    source: SourceFile,
    direct_hints: set[str],
) -> list[PackageSpec]:
    try:
        data = tomllib.loads(source.text)
    except tomllib.TOMLDecodeError:
        _add_warning(files, f"could not parse {source.relative}")
        return []
    packages = data.get("package")
    if not isinstance(packages, list):
        return []

    specs: list[PackageSpec] = []
    seen: set[str] = set()
    for package in packages:
        if not isinstance(package, Mapping):
            continue
        raw_name = package.get("name")
        if not isinstance(raw_name, str) or not raw_name:
            continue
        name = _normalize_pypi(raw_name)
        if name in seen:
            continue
        seen.add(name)
        version = package.get("version", "")
        specs.append(
            PackageSpec(
                name=name,
                ecosystem="pypi",
                version_spec=version if isinstance(version, str) else "",
                declared_in=source.relative,
                line=_line_for(source.text, raw_name),
                direct=name in direct_hints,
            )
        )
    return specs

