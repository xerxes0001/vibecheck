"""Shared Python parsing, dotted names, and local import resolution."""

from __future__ import annotations

import ast
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Final

from vibecheck.filesystem import FileIndex, SourceFile
from vibecheck.models import normalize_relative_path

_PYTHON_SUFFIX: Final[str] = ".py"


def parse_python(source: SourceFile) -> ast.Module | None:
    """Parse *source* as Python, or return None when it does not parse."""
    try:
        return ast.parse(source.text, filename=source.relative)
    except (SyntaxError, ValueError):
        return None


def _python_nodes(source: SourceFile) -> Iterable[ast.AST]:
    tree = parse_python(source)
    return ast.walk(tree) if tree is not None else ()


def dotted_name(node: ast.AST) -> str:
    """Return the dotted expression name, unwrapping calls and subscripts."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = dotted_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    if isinstance(node, ast.Call):
        return dotted_name(node.func)
    if isinstance(node, ast.Subscript):
        return dotted_name(node.value)
    return ""


def top_level_module(module: str) -> str:
    """Return the first component of a dotted module name."""
    return module.split(".", 1)[0]


@dataclass(frozen=True, slots=True, kw_only=True)
class ImportRef:
    """One Python or JavaScript import observation."""

    module: str
    file: str
    line: int
    symbol: str = ""
    alias: str = ""
    level: int = 0
    dynamic: bool = False
    specifier: str = ""


def iter_python_imports(source: SourceFile) -> tuple[ImportRef, ...]:
    """Extract every explicit import statement from one Python source file."""
    return _sorted_imports(_python_imports(source, _python_nodes(source)))


def _python_imports(source: SourceFile, nodes: Iterable[ast.AST]) -> list[ImportRef]:
    refs: list[ImportRef] = []
    for node in nodes:
        if isinstance(node, ast.Import):
            for alias in node.names:
                refs.append(
                    ImportRef(
                        module=alias.name,
                        file=source.relative,
                        line=node.lineno,
                        alias=alias.asname or "",
                    )
                )
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            level = node.level
            for alias in node.names:
                refs.append(
                    ImportRef(
                        module=module,
                        file=source.relative,
                        line=node.lineno,
                        symbol=alias.name,
                        alias=alias.asname or "",
                        level=level,
                    )
                )
    return refs


def _sorted_imports(refs: Iterable[ImportRef]) -> tuple[ImportRef, ...]:
    return tuple(
        sorted(
            refs,
            key=lambda ref: (
                ref.file,
                ref.line,
                ref.level,
                ref.module,
                ref.symbol,
                ref.alias,
            ),
        )
    )


def extract_python_imports(files: FileIndex) -> tuple[ImportRef, ...]:
    """Extract Python imports from all indexed ``.py`` files."""
    return _sorted_imports(
        ref for source in files.iter_text((_PYTHON_SUFFIX,))
        for ref in _python_imports(source, _python_nodes(source))
    )


def python_script_files(files: FileIndex) -> set[str]:
    """Resolve unambiguous PEP 621 script targets within each indexed project."""
    indexed = {source.relative for source in files.all_files}
    scripts: set[str] = set()
    for source in files.all_files:
        if source.path.name != "pyproject.toml":
            continue
        try:
            project = tomllib.loads(source.text).get("project")
        except (tomllib.TOMLDecodeError, RecursionError):
            continue
        if not isinstance(project, dict):
            continue
        root = PurePosixPath(source.relative).parent
        for group in ("scripts", "gui-scripts"):
            entries = project.get(group)
            if not isinstance(entries, dict):
                continue
            for target in entries.values():
                if not isinstance(target, str):
                    continue
                module, _, attribute = target.partition(":")
                module = module.strip()
                attribute = attribute.strip()
                if not all(part.isidentifier() for part in f"{module}.{attribute}".split(".")):
                    continue
                stem = module.replace(".", "/")
                matches = {
                    (base / f"{stem}{suffix}").as_posix()
                    for base in (root, root / "src")
                    for suffix in (".py", "/__init__.py")
                } & indexed
                if len(matches) == 1:
                    scripts.update(matches)
    return scripts


def local_module_names(files: FileIndex) -> frozenset[str]:
    """Return module names represented by indexed Python files."""
    names: set[str] = set()
    for source in files.iter_text((_PYTHON_SUFFIX,)):
        relative = normalize_relative_path(source.relative)
        if not relative:
            continue
        path = Path(relative)
        parts = list(path.with_suffix("").parts)
        if parts and parts[-1] == "__init__":
            parts.pop()
        if parts:
            names.add(".".join(parts))
    return frozenset(names)


def _existing_candidates(
    candidates: tuple[str, ...], files: FileIndex
) -> tuple[str, ...]:
    indexed = {source.relative for source in files.all_files}
    found: list[str] = []
    for candidate in candidates:
        normalized = normalize_relative_path(candidate)
        if normalized and normalized in indexed and normalized not in found:
            found.append(normalized)
    return tuple(found)


def resolve_python_import(ref: ImportRef, files: FileIndex) -> str | None:
    """Resolve *ref* to one indexed local Python file, or return None."""
    source_file = normalize_relative_path(ref.file)
    if source_file is None:
        return None
    module_parts = [part for part in ref.module.split(".") if part]
    symbol = "" if ref.symbol == "*" else ref.symbol

    if ref.level > 0:
        parent_parts = list(Path(source_file).parent.parts)
        upward = ref.level - 1
        if upward > len(parent_parts):
            return None
        if upward:
            parent_parts = parent_parts[:-upward]
        base = "/".join(part for part in parent_parts if part not in {"", "."})
        module_path = "/".join([part for part in (base, *module_parts) if part])
        roots = (module_path,) if module_path else (base,)
    else:
        if not module_parts:
            return None
        roots = ("/".join(module_parts),)

    candidates: list[str] = []
    for root in roots:
        if not root:
            continue
        module_roots = (root,)
        if ref.level == 0:
            module_roots = (root, f"src/{root}")
        for module_root in module_roots:
            candidates.extend(
                (f"{module_root}.py", f"{module_root}/__init__.py")
            )
            if symbol:
                candidates.extend(
                    (
                        f"{module_root}/{symbol}.py",
                        f"{module_root}/{symbol}/__init__.py",
                    )
                )
    if not module_parts and symbol:
        base = "/".join(part for part in Path(source_file).parent.parts if part)
        symbol_root = "/".join(part for part in (base, symbol) if part)
        candidates = [
            f"{symbol_root}.py",
            f"{symbol_root}/__init__.py",
            f"src/{symbol_root}.py",
            f"src/{symbol_root}/__init__.py",
        ]

    resolved = _existing_candidates(tuple(candidates), files)
    if len(resolved) == 1:
        return resolved[0]
    return None


__all__ = [
    "ImportRef",
    "dotted_name",
    "extract_python_imports",
    "iter_python_imports",
    "local_module_names",
    "parse_python",
    "python_script_files",
    "resolve_python_import",
    "top_level_module",
]
