"""Shared SQL, Prisma, and Supabase table/query extraction."""

from __future__ import annotations

from collections.abc import Iterable

from vibecheck.filesystem import FileIndex
from vibecheck.graph.extractors.database.models import DbQuery, DbTable
from vibecheck.graph.extractors.database.prisma import (
    extract_prisma_models,
    extract_prisma_queries,
)
from vibecheck.graph.extractors.database.sql import (
    _sql_database_tables,
    extract_sql_queries,
    line_at,
    normalize_identifier,
    sql_statements,
    strip_sql_comments,
)
from vibecheck.graph.extractors.database.supabase import extract_supabase_queries


def extract_db_tables(files: FileIndex) -> tuple[DbTable, ...]:
    """Extract SQL and Prisma table declarations."""
    tables: list[DbTable] = []
    for source in files.iter_text((".sql",)):
        tables.extend(_sql_database_tables(source))
    tables.extend(extract_prisma_models(files))
    return tuple(
        sorted(
            tables,
            key=lambda table: (table.file, table.line, table.name, table.source),
        )
    )


def extract_db_queries(
    files: FileIndex, *, python_queries: Iterable[DbQuery] | None = None
) -> tuple[DbQuery, ...]:
    """Extract static SQL, Supabase, and Prisma query facts."""
    queries: list[DbQuery] = [
        *extract_sql_queries(files, python_queries=python_queries),
        *extract_supabase_queries(files),
        *extract_prisma_queries(files),
    ]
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


__all__ = [
    "DbQuery",
    "DbTable",
    "extract_db_queries",
    "extract_db_tables",
    "extract_prisma_models",
    "extract_prisma_queries",
    "extract_sql_queries",
    "extract_supabase_queries",
    "line_at",
    "normalize_identifier",
    "sql_statements",
    "strip_sql_comments",
]
