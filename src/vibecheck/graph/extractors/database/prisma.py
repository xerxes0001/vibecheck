"""Prisma model and query extraction."""

from __future__ import annotations

import re

from vibecheck.filesystem import FileIndex
from vibecheck.graph.extractors.database.models import DbQuery, DbTable
from vibecheck.graph.extractors.database.sql import _JS_SUFFIXES
from vibecheck.graph.extractors.js_lexer import iter_tokens

_PRISMA_MODEL = re.compile(r"\bmodel\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{")
_PRISMA_OPERATIONS = {
    "findmany": "select",
    "findfirst": "select",
    "findunique": "select",
    "finduniqueorfail": "select",
    "count": "select",
    "create": "insert",
    "createmany": "insert",
    "update": "update",
    "updatemany": "update",
    "upsert": "update",
    "delete": "delete",
    "deletemany": "delete",
}
def extract_prisma_models(files: FileIndex) -> tuple[DbTable, ...]:
    """Extract Prisma ``model Name`` declarations from schema files."""
    tables: list[DbTable] = []
    for source in files.iter_text((".prisma",)):
        for number, line in enumerate(source.text.splitlines(), start=1):
            match = _PRISMA_MODEL.search(line)
            if match is None:
                continue
            tables.append(
                DbTable(
                    name=match.group(1),
                    file=source.relative,
                    line=number,
                    source="prisma",
                )
            )
    return tuple(tables)


def extract_prisma_queries(files: FileIndex) -> tuple[DbQuery, ...]:
    """Extract runtime ``prisma.<model>.<operation>()`` queries."""
    queries: list[DbQuery] = []
    for source in files.iter_text(_JS_SUFFIXES):
        tokens = list(iter_tokens(source.text))
        for index, token in enumerate(tokens):
            if (
                token.kind != "identifier"
                or token.value != "prisma"
                or index + 4 >= len(tokens)
                or tokens[index + 1].value != "."
                or tokens[index + 2].kind != "identifier"
                or tokens[index + 3].value != "."
                or tokens[index + 4].kind != "identifier"
            ):
                continue
            model = tokens[index + 2].value.lower()
            operation_name = tokens[index + 4].value.lower()
            operation = _PRISMA_OPERATIONS.get(operation_name, "unknown")
            bounded = False
            for lookahead in range(index + 5, min(len(tokens), index + 24)):
                if tokens[lookahead].value == ";":
                    break
                if (
                    tokens[lookahead].value == "."
                    and lookahead + 1 < len(tokens)
                    and tokens[lookahead + 1].value.lower()
                    in {"limit", "take", "first"}
                ):
                    bounded = True
            queries.append(
                DbQuery(
                    operation=operation,
                    tables=(model,),
                    file=source.relative,
                    line=token.line,
                    source="prisma",
                    bounded=bounded,
                )
            )
    return tuple(queries)
