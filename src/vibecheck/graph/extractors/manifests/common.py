"""Shared manifest constants, normalization, warnings, and format helpers."""

from __future__ import annotations

import json
import re
import threading
from collections.abc import Mapping

from vibecheck.filesystem import FileIndex, SourceFile

SUPPORTED_MANIFESTS = frozenset(
    {
        "requirements.txt",
        "pyproject.toml",
        "uv.lock",
        "poetry.lock",
        "package.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lock",
    }
)

_PEP_NORMALIZE = re.compile(r"[-_.]+")
_REQUIREMENT = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\s*\[[^\]]+\])?\s*(.*)$"
)
_COMMENT_SPLIT = re.compile(r"\s+#.*$")
_PNPM_PACKAGE_KEY = re.compile(
    r"^/?(?P<name>@[^/@\s]+/[^@\s]+|[^@\s]+)@(?P<version>.+)$"
)
_YARN_PACKAGE_KEY = re.compile(
    r"^(?P<name>@[^/@]+/[^@]+|[^@]+)@"
)


_WARNING_LOCK = threading.RLock()


def record_file_warning(files: FileIndex, message: str) -> None:
    """Serialize warning updates on the shared snapshot."""
    with _WARNING_LOCK:
        files.warnings = tuple(dict.fromkeys((*files.warnings, message)))


_add_warning = record_file_warning


def _normalize_pypi(name: str) -> str:
    return _PEP_NORMALIZE.sub("-", name.strip()).lower()


def _normalize_npm(name: str) -> str:
    return name.strip().removeprefix("npm:")


def _is_requirements_manifest(name: str) -> bool:
    lowered = name.lower()
    return lowered.startswith("requirements") and lowered.endswith(".txt")


def _is_supported_manifest(name: str) -> bool:
    return name in SUPPORTED_MANIFESTS or _is_requirements_manifest(name)


def _line_for(text: str, needle: str) -> int | None:
    lowered = needle.lower()
    for number, line in enumerate(text.splitlines(), start=1):
        if lowered in line.lower():
            return number
    return None

def _read_json_object(
    files: FileIndex, source: SourceFile
) -> Mapping[str, object] | None:
    try:
        data = json.loads(source.text)
    except (json.JSONDecodeError, RecursionError):
        _add_warning(files, f"could not parse {source.relative}")
        return None
    if not isinstance(data, Mapping):
        _add_warning(files, f"could not parse {source.relative}")
        return None
    return data


def _yaml_shape_is_valid(text: str) -> bool:
    if "\t" in text:
        return False
    for line in text.splitlines():
        stripped = line.split("#", 1)[0]
        if stripped.count("[") != stripped.count("]"):
            return False
        if stripped.count("{") != stripped.count("}"):
            return False
    return True


def _strip_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    return value


def _strip_jsonc(text: str) -> str | None:
    output: list[str] = []
    index = 0
    in_string = False
    escaped = False
    while index < len(text):
        char = text[index]
        next_char = text[index + 1] if index + 1 < len(text) else ""
        if in_string:
            output.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            index += 1
            continue
        if char == '"':
            in_string = True
            output.append(char)
            index += 1
            continue
        if char == "/" and next_char == "/":
            index += 2
            while index < len(text) and text[index] not in "\r\n":
                index += 1
            continue
        if char == "/" and next_char == "*":
            end = text.find("*/", index + 2)
            if end < 0:
                return None
            index = end + 2
            continue
        output.append(char)
        index += 1
    if in_string:
        return None
    without_comments = "".join(output)
    without_comments = re.sub(r",\s*([}\]])", r"\1", without_comments)
    return without_comments


def _bun_version(value: object) -> str:
    if isinstance(value, list) and value and isinstance(value[0], str):
        descriptor = value[0]
    elif isinstance(value, Mapping):
        version = value.get("version", "")
        return version if isinstance(version, str) else ""
    else:
        return ""
    match = _YARN_PACKAGE_KEY.match(descriptor)
    if match is None:
        return descriptor.rsplit("@", 1)[-1]
    return descriptor[len(match.group("name")) + 1 :]

