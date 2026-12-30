"""SQL table and query extraction."""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable

from vibecheck.filesystem import FileIndex, SourceFile
from vibecheck.graph.extractors.database.models import DbQuery, DbTable
from vibecheck.graph.extractors.js_lexer import iter_tokens
from vibecheck.graph.extractors.python import _python_nodes
from vibecheck.redaction import redact_text

_JS_SUFFIXES = (".js", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".mjs", ".cjs")
_IDENTIFIER = r'(?:"[^"]+"|[A-Za-z_][A-Za-z0-9_$]*)'
_CREATE_TABLE = re.compile(
    rf"\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?"
    rf"(?:(?P<schema>{_IDENTIFIER})\.)?(?P<table>{_IDENTIFIER})",
    re.IGNORECASE,
)
_ENABLE_RLS = re.compile(
    rf"\bALTER\s+TABLE\s+(?:ONLY\s+)?(?:IF\s+EXISTS\s+)?"
    rf"(?:(?P<schema>{_IDENTIFIER})\.)?(?P<table>{_IDENTIFIER})"
    rf"[\s\S]*?\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b",
    re.IGNORECASE,
)
_PRISMA_MODEL = re.compile(r"\bmodel\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{")
_SQL_OP = re.compile(r"^\s*(SELECT|INSERT|UPDATE|DELETE)\b", re.IGNORECASE)
_SQL_TABLE_PATTERNS = (
    re.compile(
        rf"\bFROM\s+(?:(?P<schema>{_IDENTIFIER})\.)?(?P<table>{_IDENTIFIER})",
        re.IGNORECASE,
    ),
    re.compile(
        rf"\bJOIN\s+(?:(?P<schema>{_IDENTIFIER})\.)?(?P<table>{_IDENTIFIER})",
        re.IGNORECASE,
    ),
    re.compile(
        rf"\bINTO\s+(?:(?P<schema>{_IDENTIFIER})\.)?(?P<table>{_IDENTIFIER})",
        re.IGNORECASE,
    ),
    re.compile(
        rf"\bUPDATE\s+(?:(?P<schema>{_IDENTIFIER})\.)?(?P<table>{_IDENTIFIER})",
        re.IGNORECASE,
    ),
)

def line_at(text: str, offset: int) -> int:
    """Return the 1-based line at byte *offset*."""
    return text.count("\n", 0, offset) + 1


def strip_sql_comments(text: str) -> str:
    """Remove SQL line/block comments while preserving line positions."""
    output: list[str] = []
    index = 0
    quote = ""
    while index < len(text):
        char = text[index]
        next_char = text[index + 1] if index + 1 < len(text) else ""
        if quote:
            output.append(char)
            if char == quote and next_char == quote:
                output.append(next_char)
                index += 2
                continue
            if char == quote:
                quote = ""
            index += 1
            continue
        if char == "'":
            quote = char
            output.append(char)
            index += 1
            continue
        if char == "-" and next_char == "-":
            index += 2
            while index < len(text) and text[index] not in "\r\n":
                index += 1
            continue
        if char == "/" and next_char == "*":
            index += 2
            while index + 1 < len(text) and text[index : index + 2] != "*/":
                output.append("\n" if text[index] == "\n" else " ")
                index += 1
            index = min(len(text), index + 2)
            continue
        output.append(char)
        index += 1
    return "".join(output)


def sql_statements(text: str) -> list[tuple[int, str]]:
    """Split SQL source into ``(line, statement)`` records."""
    cleaned = strip_sql_comments(text)
    statements: list[tuple[int, str]] = []
    start = 0
    for index, char in enumerate(cleaned):
        if char != ";":
            continue
        raw = cleaned[start:index]
        stripped = raw.strip()
        if stripped:
            leading = len(raw) - len(raw.lstrip())
            statements.append((line_at(cleaned, start + leading), stripped))
        start = index + 1
    tail = cleaned[start:]
    if tail.strip():
        leading = len(tail) - len(tail.lstrip())
        statements.append((line_at(cleaned, start + leading), tail.strip()))
    return statements


def normalize_identifier(value: str) -> str:
    """Normalize one quoted or unquoted SQL identifier."""
    return value.strip().strip('"').lower()


def _sql_database_tables(source: SourceFile) -> list[DbTable]:
    statements = sql_statements(source.text)
    enabled: set[tuple[str, str]] = set()
    for _line, statement in statements:
        enable = _ENABLE_RLS.search(statement)
        if enable is None:
            continue
        schema = normalize_identifier(enable.group("schema") or "public")
        enabled.add((schema, normalize_identifier(enable.group("table"))))
    tables: list[DbTable] = []
    for line, statement in statements:
        create = _CREATE_TABLE.match(statement)
        if create is None:
            continue
        schema_name = normalize_identifier(create.group("schema") or "public")
        table_name = normalize_identifier(create.group("table"))
        tables.append(
            DbTable(
                name=table_name,
                schema=schema_name,
                file=source.relative,
                line=line,
                rls_enabled=(schema_name, table_name) in enabled,
                source="sql",
            )
        )
    return tables

def _sql_query(
    text: str,
    *,
    file: str,
    line_base: int,
    source: str,
) -> list[DbQuery]:
    queries: list[DbQuery] = []
    for statement_line, statement in sql_statements(text):
        operation_match = _SQL_OP.match(statement)
        if operation_match is None:
            continue
        operation = operation_match.group(1).lower()
        tables: list[str] = []
        for pattern in _SQL_TABLE_PATTERNS:
            for match in pattern.finditer(statement):
                table = normalize_identifier(match.group("table"))
                if table and table not in tables:
                    tables.append(table)
        if not tables:
            continue
        queries.append(
            DbQuery(
                operation=operation,
                tables=tuple(tables),
                file=file,
                line=line_base + statement_line - 1,
                source=source,
                bounded=bool(re.search(r"\bLIMIT\b", statement, re.IGNORECASE)),
                raw=redact_text(statement)[:160],
            )
        )
    return queries


def _python_sql_queries(source: SourceFile, nodes: Iterable[ast.AST]) -> list[DbQuery]:
    queries: list[DbQuery] = []
    for node in nodes:
        if not isinstance(node, ast.Call) or not node.args:
            continue
        first = node.args[0]
        if not isinstance(first, ast.Constant) or not isinstance(first.value, str):
            continue
        if not _SQL_OP.match(first.value):
            continue
        queries.extend(
            _sql_query(
                first.value,
                file=source.relative,
                line_base=node.lineno,
                source="sql",
            )
        )
    return queries


def extract_sql_queries(
    files: FileIndex, *, python_queries: Iterable[DbQuery] | None = None
) -> tuple[DbQuery, ...]:
    """Extract static SQL string literals passed to database calls."""
    if python_queries is None:
        python_queries = (
            query for source in files.iter_text((".py",))
            for query in _python_sql_queries(source, _python_nodes(source))
        )
    queries = list(python_queries)
    for source in files.iter_text(_JS_SUFFIXES):
        for token in iter_tokens(source.text):
            if token.kind != "string" or not _SQL_OP.match(token.value):
                continue
            queries.extend(
                _sql_query(
                    token.value,
                    file=source.relative,
                    line_base=token.line,
                    source="sql",
                )
            )
    return tuple(
        sorted(
            queries,
            key=lambda query: (
                query.file,
                query.line,
                query.operation,
                query.tables,
                query.source,
            ),
        )
    )
