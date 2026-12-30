"""Operations production lens: lockfiles, structured logs, and Docker context."""

from __future__ import annotations

import ast
from pathlib import PurePosixPath

from vibecheck.filesystem import FileIndex, SourceFile
from vibecheck.graph.extractors.js_lexer import iter_tokens
from vibecheck.graph.extractors.python import parse_python
from vibecheck.graph.models import Layer, NodeKind, RepoGraph
from vibecheck.lenses.registry import lens_finding
from vibecheck.models import Finding, normalize_relative_path

_RULE_CAP = 10
_JS_LOCKFILES = frozenset(
    {
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lock",
        "bun.lockb",
    }
)
_PYTHON_LOCKFILES = frozenset({"uv.lock", "poetry.lock", "pipfile.lock"})
_PYTHON_MANIFESTS = frozenset({"pyproject.toml", "requirements.txt"})
_JS_SUFFIXES = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"})


def _indexed_paths(graph: RepoGraph, files: FileIndex | None) -> list[str]:
    if files is not None:
        return sorted(
            {
                normalize_relative_path(source.relative)
                for source in files.all_files
                if normalize_relative_path(source.relative)
            }
        )
    return sorted(
        {
            normalize_relative_path(node.file)
            for node in graph.nodes
            if normalize_relative_path(node.file)
        }
    )


def _basename(path: str) -> str:
    return PurePosixPath(path).name.lower()


def _manifest_path(paths: list[str], basenames: set[str]) -> str | None:
    matches = [path for path in paths if _basename(path) in basenames]
    return min(matches, key=lambda path: (_basename(path), path)) if matches else None


def _lockfile_findings(
    graph: RepoGraph, files: FileIndex | None
) -> list[Finding]:
    paths = _indexed_paths(graph, files)
    names = {_basename(path) for path in paths}
    findings: list[Finding] = []

    if "package.json" in names and not (names & _JS_LOCKFILES):
        manifest = _manifest_path(paths, {"package.json"})
        findings.append(
            lens_finding(
                lens="ops",
                rule="missing-lockfile",
                file=manifest,
                line=1,
                problem="the JavaScript manifest has no dependency lockfile.",
            )
        )

    if names & _PYTHON_MANIFESTS:
        python_satisfied = bool(names & _PYTHON_LOCKFILES)
        if not python_satisfied and files is not None:
            requirement_sources = [
                source
                for source in files.all_files
                if _basename(source.relative) == "requirements.txt"
            ]
            python_satisfied = any(
                any(
                    "==" in line.split("#", 1)[0]
                    for line in source.text.splitlines()
                    if line.strip()
                )
                for source in requirement_sources
            )
        if not python_satisfied:
            manifest = _manifest_path(paths, _PYTHON_MANIFESTS)
            findings.append(
                lens_finding(
                    lens="ops",
                    rule="missing-lockfile",
                    file=manifest,
                    line=1,
                    problem="the Python manifest has no dependency lockfile.",
                )
            )
    return findings[:2]


def _first_python_print(source: SourceFile) -> int | None:
    tree = parse_python(source)
    if tree is None:
        return None
    lines = source.text.splitlines()
    candidates: list[int] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if not isinstance(node.func, ast.Name) or node.func.id != "print":
            continue
        line = node.lineno
        text = lines[line - 1] if 0 < line <= len(lines) else ""
        if "json.dumps" in text:
            continue
        candidates.append(line)
    return min(candidates) if candidates else None


def _first_js_console_log(source: SourceFile) -> int | None:
    tokens = list(iter_tokens(source.text))
    lines = source.text.splitlines()
    candidates: list[int] = []
    for index in range(len(tokens) - 3):
        first, dot, method, opening = tokens[index : index + 4]
        if (
            first.kind == "identifier"
            and first.value == "console"
            and dot.value == "."
            and method.kind == "identifier"
            and method.value == "log"
            and opening.value == "("
        ):
            line = first.line
            text = lines[line - 1] if 0 < line <= len(lines) else ""
            if "JSON.stringify" in text or "json.dumps" in text:
                continue
            candidates.append(line)
    return min(candidates) if candidates else None


def _logging_findings(
    graph: RepoGraph, files: FileIndex | None
) -> list[Finding]:
    if files is None:
        return []
    server_files = {
        normalize_relative_path(node.file)
        for node in graph.nodes
        if node.file
        and (
            node.kind is NodeKind.API_ROUTE
            or node.layer is Layer.API
        )
    }
    sources = {source.relative: source for source in files.all_files}
    findings: list[Finding] = []
    for file in sorted(server_files):
        if not file:
            continue
        source = sources.get(file)
        if source is None:
            continue
        suffix = PurePosixPath(file).suffix.lower()
        if suffix == ".py":
            line = _first_python_print(source)
        elif suffix in _JS_SUFFIXES:
            line = _first_js_console_log(source)
        else:
            line = None
        if line is None:
            continue
        findings.append(
            lens_finding(
                lens="ops",
                rule="unstructured-server-logging",
                file=file,
                line=line,
                problem="server-side logging writes unstructured text to standard output.",
            )
        )
        if len(findings) == _RULE_CAP:
            break
    return findings


def _dockerignore_findings(
    graph: RepoGraph, files: FileIndex | None
) -> list[Finding]:
    paths = _indexed_paths(graph, files)
    names = {_basename(path) for path in paths}
    if ".dockerignore" in names:
        return []
    dockerfiles = [
        path
        for path in paths
        if (name := _basename(path)) == "dockerfile" or name.startswith("dockerfile.")
    ]
    if not dockerfiles:
        return []
    first = min(dockerfiles)
    return [
        lens_finding(
            lens="ops",
            rule="missing-dockerignore",
            file=first,
            line=1,
            problem="the Dockerfile has no matching .dockerignore file.",
        )
    ]


def evaluate(
    graph: RepoGraph, *, files: FileIndex | None = None
) -> tuple[Finding, ...]:
    """Evaluate all operations rules deterministically."""
    findings = [
        *_lockfile_findings(graph, files),
        *_logging_findings(graph, files),
        *_dockerignore_findings(graph, files),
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
