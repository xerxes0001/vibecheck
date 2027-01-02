"""JavaScript ecosystem manifest and lockfile parsers."""

from __future__ import annotations

import json
from collections.abc import Mapping

from vibecheck.filesystem import FileIndex, SourceFile
from vibecheck.graph.extractors.manifests.common import (
    _PNPM_PACKAGE_KEY,
    _YARN_PACKAGE_KEY,
    _add_warning,
    _bun_version,
    _line_for,
    _normalize_npm,
    _read_json_object,
    _strip_jsonc,
    _strip_quotes,
    _yaml_shape_is_valid,
)
from vibecheck.graph.extractors.manifests.models import PackageSpec


def _npm_dependencies(data: Mapping[str, object]) -> list[tuple[str, str]]:
    dependencies: list[tuple[str, str]] = []
    for section in (
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
    ):
        values = data.get(section)
        if not isinstance(values, Mapping):
            continue
        for raw_name, raw_version in values.items():
            if not isinstance(raw_name, str):
                continue
            name = _normalize_npm(raw_name)
            if not name:
                continue
            version = raw_version if isinstance(raw_version, str) else ""
            dependencies.append((name, version))
    return dependencies


def _parse_package_json(files: FileIndex, source: SourceFile) -> list[PackageSpec]:
    data = _read_json_object(files, source)
    if data is None:
        return []
    specs: list[PackageSpec] = []
    seen: set[str] = set()
    for name, version in _npm_dependencies(data):
        if name in seen:
            continue
        seen.add(name)
        specs.append(
            PackageSpec(
                name=name,
                ecosystem="npm",
                version_spec=version,
                declared_in=source.relative,
                line=_line_for(source.text, name),
                direct=True,
            )
        )
    return specs


def _package_name_from_node_modules(path: str) -> str | None:
    marker = "node_modules/"
    if marker not in path:
        return None
    remainder = path.rsplit(marker, 1)[1].strip("/")
    if not remainder:
        return None
    parts = remainder.split("/")
    if parts[0].startswith("@") and len(parts) >= 2:
        return f"{parts[0]}/{parts[1]}"
    return parts[0]


def _parse_package_lock(files: FileIndex, source: SourceFile, npm_direct: Mapping[str, str]) -> list[PackageSpec]:
    data = _read_json_object(files, source)
    if data is None:
        return []
    raw_packages = data.get("packages")
    packages: Mapping[str, object]
    if isinstance(raw_packages, Mapping):
        packages = raw_packages
    else:
        packages = {}

    specs: list[PackageSpec] = []
    seen: set[str] = set()
    for path, details in packages.items():
        if not isinstance(path, str) or not path:
            continue
        name = _package_name_from_node_modules(path)
        if not name or name in seen:
            continue
        seen.add(name)
        version = ""
        if isinstance(details, Mapping):
            raw_version = details.get("version", "")
            if isinstance(raw_version, str):
                version = raw_version
        specs.append(
            PackageSpec(
                name=name,
                ecosystem="npm",
                version_spec=npm_direct.get(name, version),
                declared_in=source.relative,
                line=_line_for(source.text, f'"{path}"'),
                direct=name in npm_direct,
            )
        )

    legacy = data.get("dependencies")
    if isinstance(legacy, Mapping):
        for raw_name, details in legacy.items():
            if not isinstance(raw_name, str) or raw_name in seen:
                continue
            name = _normalize_npm(raw_name)
            version = ""
            if isinstance(details, Mapping):
                raw_version = details.get("version", "")
                if isinstance(raw_version, str):
                    version = raw_version
            seen.add(name)
            is_direct = name in npm_direct
            specs.append(
                PackageSpec(
                    name=name,
                    ecosystem="npm",
                    version_spec=npm_direct.get(name, version),
                    declared_in=source.relative,
                    line=_line_for(source.text, raw_name),
                    direct=is_direct,
                )
            )
    return specs


def _parse_pnpm_lock(files: FileIndex, source: SourceFile, direct_hints: Mapping[str, str]) -> list[PackageSpec]:
    if not _yaml_shape_is_valid(source.text):
        _add_warning(files, f"could not parse {source.relative}")
        return []

    importer_specifiers: dict[str, tuple[str, int]] = {}
    package_versions: dict[str, tuple[str, int]] = {}
    lines = source.text.splitlines()
    in_importers = False
    in_packages = False
    in_dependencies = False
    dependency_indent = -1
    current_direct = ""

    for number, raw in enumerate(lines, start=1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        key = raw.strip()
        if indent == 0:
            in_importers = key.startswith("importers:")
            in_packages = key.startswith("packages:")
            in_dependencies = False
            current_direct = ""
            continue

        if in_importers:
            if key in {
                "dependencies:",
                "devDependencies:",
                "optionalDependencies:",
            }:
                in_dependencies = True
                dependency_indent = indent
                current_direct = ""
                continue
            if in_dependencies:
                if indent <= dependency_indent:
                    in_dependencies = False
                    current_direct = ""
                    continue
                stripped = key.removesuffix(":")
                if indent == dependency_indent + 2:
                    name = _normalize_npm(_strip_quotes(stripped))
                    if name:
                        current_direct = name
                        importer_specifiers.setdefault(name, ("", number))
                elif (
                    indent == dependency_indent + 4
                    and key.startswith("specifier:")
                    and current_direct
                ):
                    value = _strip_quotes(key.split(":", 1)[1])
                    _, line_number = importer_specifiers[current_direct]
                    importer_specifiers[current_direct] = (value, line_number)
            continue

        if in_packages and indent == 2 and key.endswith(":"):
            raw_key = _strip_quotes(key[:-1])
            match = _PNPM_PACKAGE_KEY.match(raw_key)
            if match is None:
                continue
            name = _normalize_npm(match.group("name"))
            package_versions[name] = (match.group("version"), number)

    entries: dict[str, PackageSpec] = {}
    for name, (specifier, line_number) in importer_specifiers.items():
        direct = name in direct_hints
        entries[name] = PackageSpec(
            name=name,
            ecosystem="npm",
            version_spec=direct_hints.get(name, specifier),
            declared_in=source.relative,
            line=line_number,
            direct=direct,
        )
    for name, (version, line_number) in package_versions.items():
        direct = name in direct_hints
        existing = entries.get(name)
        entries[name] = PackageSpec(
            name=name,
            ecosystem="npm",
            version_spec=direct_hints.get(name, version),
            declared_in=source.relative,
            line=(
                existing.line
                if direct and existing is not None
                else line_number
            ),
            direct=direct,
        )
    return list(entries.values())


def _yarn_header_name(header: str) -> tuple[str, str] | None:
    first = header.split(",", 1)[0].strip()
    first = _strip_quotes(first)
    if not first or first.startswith("__metadata"):
        return None
    match = _YARN_PACKAGE_KEY.match(first)
    if match is None:
        return None
    return _normalize_npm(match.group("name")), first.split("@", 1)[1] if not first.startswith("@") else first[len(match.group("name")) + 1 :]


def _parse_yarn_lock(source: SourceFile, direct_hints: Mapping[str, str]) -> list[PackageSpec]:
    entries: dict[str, PackageSpec] = {}
    current_name = ""
    current_header_spec = ""
    current_line: int | None = None

    for number, raw in enumerate(source.text.splitlines(), start=1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if not raw[0].isspace() and raw.rstrip().endswith(":"):
            header = raw.rstrip()[:-1]
            parsed = _yarn_header_name(header)
            if parsed is None:
                current_name = ""
                continue
            current_name, current_header_spec = parsed
            current_line = number
            direct = current_name in direct_hints
            entries[current_name] = PackageSpec(
                name=current_name,
                ecosystem="npm",
                version_spec=(
                    direct_hints[current_name]
                    if direct
                    else current_header_spec
                ),
                declared_in=source.relative,
                line=number,
                direct=direct,
            )
        elif current_name:
            stripped = raw.strip()
            if stripped.startswith("version "):
                version = _strip_quotes(stripped[len("version ") :])
                existing = entries[current_name]
                if not existing.direct:
                    entries[current_name] = PackageSpec(
                        name=existing.name,
                        ecosystem="npm",
                        version_spec=version,
                        declared_in=source.relative,
                        line=current_line,
                        direct=False,
                    )
            elif stripped.startswith("version:"):
                version = _strip_quotes(stripped.split(":", 1)[1])
                existing = entries[current_name]
                if not existing.direct:
                    entries[current_name] = PackageSpec(
                        name=existing.name,
                        ecosystem="npm",
                        version_spec=version,
                        declared_in=source.relative,
                        line=current_line,
                        direct=False,
                    )
    return list(entries.values())


def _parse_bun_lock(files: FileIndex, source: SourceFile, direct_hints: Mapping[str, str]) -> list[PackageSpec]:
    cleaned = _strip_jsonc(source.text)
    if cleaned is None:
        _add_warning(files, f"could not parse {source.relative}")
        return []
    try:
        data = json.loads(cleaned)
    except (json.JSONDecodeError, RecursionError):
        _add_warning(files, f"could not parse {source.relative}")
        return []
    if not isinstance(data, Mapping):
        _add_warning(files, f"could not parse {source.relative}")
        return []

    entries: dict[str, PackageSpec] = {}
    packages = data.get("packages")
    if isinstance(packages, Mapping):
        for raw_name, value in packages.items():
            if not isinstance(raw_name, str):
                continue
            name = _normalize_npm(raw_name)
            if not name:
                continue
            direct = name in direct_hints
            entries[name] = PackageSpec(
                name=name,
                ecosystem="npm",
                version_spec=direct_hints.get(name, _bun_version(value)),
                declared_in=source.relative,
                line=_line_for(source.text, raw_name),
                direct=direct,
            )
    return list(entries.values())

