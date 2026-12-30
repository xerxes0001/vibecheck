"""Strict environment-variable read extraction shared by checks and graph."""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from vibecheck.filesystem import FileIndex, SourceFile
from vibecheck.graph.extractors.js_lexer import Token, iter_tokens
from vibecheck.graph.extractors.python import _python_nodes, dotted_name
from vibecheck.redaction import redact_text

_EXAMPLE_FILES = (".env.example", ".env.sample", ".env.template")
_JS_SUFFIXES = (".js", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".mjs", ".cjs")
_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_BROAD_ENV_TOKEN = re.compile(r"^(?:env|[A-Z][A-Z0-9_]{2,})$")


@dataclass(frozen=True, slots=True, kw_only=True)
class EnvRead:
    name: str
    file: str
    line: int
    language: str
    expression: str = ""


def _expression_for(source: SourceFile, line: int) -> str:
    lines = source.text.splitlines()
    raw = lines[line - 1].strip() if 0 < line <= len(lines) else ""
    return redact_text(raw)[:120]


def _python_reads(source: SourceFile, nodes: Iterable[ast.AST]) -> list[EnvRead]:
    reads: list[EnvRead] = []
    for node in nodes:
        name: str | None = None
        if isinstance(node, ast.Call):
            callee = dotted_name(node.func)
            if callee in {"os.getenv", "os.environ.get"} and node.args:
                first = node.args[0]
                if isinstance(first, ast.Constant) and isinstance(first.value, str):
                    name = first.value
        elif (
            isinstance(node, ast.Subscript)
            and dotted_name(node.value) == "os.environ"
            and isinstance(node.slice, ast.Constant)
            and isinstance(node.slice.value, str)
        ):
            name = node.slice.value
        if name and _ENV_NAME.match(name):
            reads.append(
                EnvRead(
                    name=name,
                    file=source.relative,
                    line=node.lineno,
                    language="python",
                    expression=_expression_for(source, node.lineno),
                )
            )
    return reads


def _javascript_reads(source: SourceFile) -> list[EnvRead]:
    tokens = list(iter_tokens(source.text))
    reads: list[EnvRead] = []
    for index, token in enumerate(tokens):
        if token.kind != "identifier" or token.value != "env":
            continue
        process_root = (
            index >= 2
            and tokens[index - 2].value == "process"
            and tokens[index - 1].value == "."
        )
        deno_root = (
            index >= 2
            and tokens[index - 2].value == "Deno"
            and tokens[index - 1].value == "."
        )
        import_root = (
            index >= 4
            and tokens[index - 4].value == "import"
            and tokens[index - 3].value == "."
            and tokens[index - 2].value == "meta"
            and tokens[index - 1].value == "."
        )
        if not (process_root or deno_root or import_root):
            continue
        name: str | None = None
        if index + 2 < len(tokens) and tokens[index + 1].value == ".":
            candidate = tokens[index + 2]
            if candidate.kind != "identifier":
                continue
            if (
                deno_root
                and candidate.value == "get"
                and index + 4 < len(tokens)
                and tokens[index + 3].value == "("
                and tokens[index + 4].kind == "string"
            ):
                name = tokens[index + 4].value
            elif candidate.value != "get":
                name = candidate.value
        elif (
            index + 3 < len(tokens)
            and tokens[index + 1].value == "["
            and tokens[index + 2].kind == "string"
            and tokens[index + 3].value == "]"
        ):
            name = tokens[index + 2].value
        if name and _ENV_NAME.match(name):
            reads.append(
                EnvRead(
                    name=name,
                    file=source.relative,
                    line=token.line,
                    language="javascript",
                    expression=_expression_for(source, token.line),
                )
            )
    return reads


def extract_env_reads(
    files: FileIndex, *, python_reads: Iterable[EnvRead] | None = None
) -> tuple[EnvRead, ...]:
    """Extract strict environment reads from indexed Python and JS/TS files."""
    if python_reads is None:
        python_reads = (
            read for source in files.iter_text((".py",))
            for read in _python_reads(source, _python_nodes(source))
        )
    reads = list(python_reads)
    for source in files.iter_text(_JS_SUFFIXES):
        reads.extend(_javascript_reads(source))
    deduped: dict[tuple[str, int, str], EnvRead] = {}
    for read in reads:
        deduped.setdefault((read.file, read.line, read.name), read)
    return tuple(
        sorted(
            deduped.values(),
            key=lambda read: (read.file, read.line, read.name, read.language),
        )
    )


def documented_env_names(files: FileIndex) -> frozenset[str]:
    """Return names documented in common ``.env.*`` example files."""
    names: set[str] = set()
    for source in files.iter_text(()):
        if Path(source.relative).name not in _EXAMPLE_FILES:
            continue
        for raw in source.text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            name = line.split("=", 1)[0].strip()
            if _ENV_NAME.match(name):
                names.add(name)
    return frozenset(names)


def iter_env_references(tokens: Sequence[Token]) -> Iterator[Token]:
    """Yield token candidates that name an environment reference."""
    for token in tokens:
        if token.kind != "identifier":
            continue
        if _BROAD_ENV_TOKEN.match(token.value):
            yield token


__all__ = [
    "EnvRead",
    "documented_env_names",
    "extract_env_reads",
    "iter_env_references",
]
