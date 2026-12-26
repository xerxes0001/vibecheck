"""Read-only, bounded project detection for VibeCheck.

Detection never executes or imports project code and never reads file contents
beyond filesystem metadata. The walk skips symlinks and dependency/build/cache
folders, stops after a fixed number of files, and reports unreadable folders as
safe warnings instead of crashing.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path

from . import masking

__all__ = ["ProjectInfo", "detect_project"]

_PYTHON_EXTENSIONS = frozenset({".py"})
_JAVASCRIPT_EXTENSIONS = frozenset({".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"})
_IGNORED_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "dist",
        "build",
        ".next",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "htmlcov",
        ".coverage",
    }
)
_PYTHON_MANIFESTS = frozenset({"requirements.txt", "pyproject.toml", "pylock.toml"})
_MAX_FILES = 20_000
_MAX_ROOT_FILES = 4_000

Entry = tuple[str, bool, bool]


@dataclass(frozen=True)
class ProjectInfo:
    """Read-only summary of the relevant files in a project folder."""

    root: Path
    languages: tuple[str, ...]
    python_files: tuple[str, ...]
    javascript_files: tuple[str, ...]
    has_python: bool
    has_javascript: bool
    root_files: tuple[str, ...]
    warnings: tuple[str, ...] = ()


def _relative_for_warning(path: Path, root: Path) -> str:
    try:
        rel = path.relative_to(root).as_posix()
    except ValueError:
        rel = "."
    return masking.mask_path(rel or ".")


def _scan_dir(directory: Path, root: Path, warnings: list[str]) -> list[Entry]:
    try:
        with os.scandir(directory) as iterator:
            raw_entries = list(iterator)
    except OSError:
        rel = _relative_for_warning(directory, root)
        warnings.append(f"A folder could not be read and was skipped: {rel}")
        return []
    entries: list[Entry] = []
    for entry in raw_entries:
        try:
            if entry.is_symlink():
                continue
            is_dir = entry.is_dir(follow_symlinks=False)
            is_file = entry.is_file(follow_symlinks=False)
        except OSError:
            continue
        if is_dir or is_file:
            entries.append((entry.name, is_dir, is_file))
    entries.sort(key=lambda item: item[0])
    return entries


def _is_python_manifest(name: str) -> bool:
    lower = name.lower()
    return lower in _PYTHON_MANIFESTS or fnmatchcase(lower, "requirements-*.txt")


def _classify_file(
    name: str,
    relative: str,
    python_files: list[str],
    javascript_files: list[str],
) -> None:
    suffix = Path(name).suffix.lower()
    if suffix in _PYTHON_EXTENSIONS:
        python_files.append(relative)
    elif suffix in _JAVASCRIPT_EXTENSIONS:
        javascript_files.append(relative)


def detect_project(root: Path) -> ProjectInfo:
    """Return a deterministic :class:`ProjectInfo` for *root*.

    The folder is only read with ``scandir``/``lstat``-style metadata calls.
    Symlinks are skipped, ignored directories are not entered, and the walk is
    bounded by :data:`_MAX_FILES`.
    """
    try:
        root_resolved = Path(root).resolve()
    except (OSError, RuntimeError):
        root_resolved = Path(os.path.abspath(os.fspath(root)))

    warnings: list[str] = []
    python_files: list[str] = []
    javascript_files: list[str] = []
    truncated = False
    walked_files = 0

    root_entries = _scan_dir(root_resolved, root_resolved, warnings)
    root_files_all = [name for name, _is_dir, is_file in root_entries if is_file]
    root_files_capped = root_files_all[:_MAX_ROOT_FILES]
    if len(root_files_all) > _MAX_ROOT_FILES:
        warnings.append(
            f"The project root contains more than {_MAX_ROOT_FILES} files; "
            "only the first names were listed."
        )

    root_has_python_manifest = any(_is_python_manifest(name) for name in root_files_all)
    root_has_package_json = any(name.lower() == "package.json" for name in root_files_all)

    for name in root_files_all:
        if walked_files >= _MAX_FILES:
            truncated = True
            break
        walked_files += 1
        _classify_file(name, name, python_files, javascript_files)

    stack: list[tuple[Path, str]] = []
    if not truncated:
        subdirs = [
            (root_resolved / name, name)
            for name, is_dir, _is_file in root_entries
            if is_dir and name.lower() not in _IGNORED_DIRS
        ]
        stack.extend(reversed(subdirs))

    while stack and not truncated:
        directory, rel_prefix = stack.pop()
        entries = _scan_dir(directory, root_resolved, warnings)
        subdirs = []
        for name, is_dir, is_file in entries:
            relative = f"{rel_prefix}/{name}"
            if is_dir:
                if name.lower() not in _IGNORED_DIRS:
                    subdirs.append((directory / name, relative))
                continue
            if not is_file:
                continue
            if walked_files >= _MAX_FILES:
                truncated = True
                break
            walked_files += 1
            _classify_file(name, relative, python_files, javascript_files)
        if truncated:
            break
        stack.extend(reversed(subdirs))

    if truncated:
        warnings.append(f"The project has more than {_MAX_FILES} files; detection stopped early.")

    python_sorted = tuple(sorted(python_files))
    javascript_sorted = tuple(sorted(javascript_files))
    root_files_sorted = tuple(sorted(root_files_capped))
    warnings_sorted = tuple(sorted(set(warnings)))

    has_python = bool(python_sorted) or root_has_python_manifest
    has_javascript = bool(javascript_sorted) or root_has_package_json
    languages: list[str] = []
    if has_python:
        languages.append("python")
    if has_javascript:
        languages.append("javascript")

    return ProjectInfo(
        root=root_resolved,
        languages=tuple(languages),
        python_files=python_sorted,
        javascript_files=javascript_sorted,
        has_python=has_python,
        has_javascript=has_javascript,
        root_files=root_files_sorted,
        warnings=warnings_sorted,
    )
