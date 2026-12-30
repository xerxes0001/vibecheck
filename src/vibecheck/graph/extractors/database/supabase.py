"""Supabase client query extraction."""

from __future__ import annotations

from collections.abc import Sequence

from vibecheck.filesystem import FileIndex
from vibecheck.graph.extractors.database.models import DbQuery
from vibecheck.graph.extractors.database.sql import _JS_SUFFIXES
from vibecheck.graph.extractors.js_lexer import (
    Token,
    iter_tokens,
    matching_back,
    matching_index,
)

_SUPABASE_FACTORIES = frozenset(
    {"createBrowserClient", "createClient", "createServerClient", "SupabaseClient"}
)

def _is_supabase_module(value: str) -> bool:
    return value.startswith("@supabase/")


def _import_bindings(
    tokens: Sequence[Token],
    start: int,
    end: int,
) -> set[str]:
    bindings: set[str] = set()
    cursor = start
    while cursor < end:
        token = tokens[cursor]
        if token.value == "{":
            close = matching_index(tokens, cursor, "{", "}")
            if close is None or close > end:
                break
            segments: list[list[str]] = [[]]
            for item in tokens[cursor + 1 : close]:
                if item.value == ",":
                    segments.append([])
                elif item.kind == "identifier":
                    segments[-1].append(item.value)
            for segment in segments:
                identifiers = [
                    value for value in segment if value not in {"as", "type"}
                ]
                if identifiers:
                    bindings.add(identifiers[-1])
            cursor = close + 1
            continue
        if token.kind == "identifier" and token.value not in {"type"}:
            if cursor + 1 < end and tokens[cursor + 1].value == "as":
                continue
            if cursor > start and tokens[cursor - 1].value == "as":
                bindings.add(token.value)
            else:
                bindings.add(token.value)
        cursor += 1
    return bindings


def _supabase_client_names(tokens: Sequence[Token]) -> set[str]:
    factory_bindings: set[str] = set()
    for index, token in enumerate(tokens):
        if token.kind == "identifier" and token.value == "import":
            cursor = index + 1
            limit = min(len(tokens), index + 100)
            from_index = next(
                (
                    candidate
                    for candidate in range(cursor, limit)
                    if tokens[candidate].value == "from"
                ),
                None,
            )
            if (
                from_index is not None
                and from_index + 1 < len(tokens)
                and tokens[from_index + 1].kind == "string"
                and _is_supabase_module(tokens[from_index + 1].value)
            ):
                factory_bindings.update(
                    _import_bindings(tokens, cursor, from_index)
                )
        if (
            token.kind == "identifier"
            and token.value == "require"
            and index + 2 < len(tokens)
            and tokens[index + 1].value == "("
            and tokens[index + 2].kind == "string"
            and _is_supabase_module(tokens[index + 2].value)
        ):
            assignment = next(
                (
                    candidate
                    for candidate in range(index - 1, max(-1, index - 20), -1)
                    if tokens[candidate].value in {"=", "const", "let", "var"}
                ),
                None,
            )
            if assignment is not None and tokens[assignment].value == "=":
                if assignment > 0 and tokens[assignment - 1].kind == "identifier":
                    factory_bindings.add(tokens[assignment - 1].value)
                elif assignment > 1 and tokens[assignment - 1].value == "}":
                    open_brace = matching_back(
                        tokens, assignment - 1, "{", "}"
                    )
                    if open_brace is not None:
                        factory_bindings.update(
                            _import_bindings(tokens, open_brace, assignment - 1)
                        )

    clients: set[str] = set()
    if not factory_bindings:
        return clients
    changed = True
    while changed:
        changed = False
        for index, token in enumerate(tokens):
            if token.value != "=" or index == 0:
                continue
            left = tokens[index - 1]
            if left.kind != "identifier":
                continue
            cursor = index + 1
            if cursor < len(tokens) and tokens[cursor].value == "new":
                cursor += 1
            if cursor >= len(tokens) or tokens[cursor].kind != "identifier":
                continue
            candidate = tokens[cursor].value
            if (
                candidate in factory_bindings or candidate in clients
            ) and left.value not in clients:
                clients.add(left.value)
                changed = True
    return clients


def extract_supabase_queries(files: FileIndex) -> tuple[DbQuery, ...]:
    """Extract Supabase ``.from('table').select(...)`` style queries."""
    queries: list[DbQuery] = []
    for source in files.iter_text(_JS_SUFFIXES):
        tokens = list(iter_tokens(source.text))
        client_names = _supabase_client_names(tokens)
        for index, token in enumerate(tokens):
            if (
                token.kind != "identifier"
                or token.value not in {"from", "table"}
                or index < 2
                or tokens[index - 1].value != "."
            ):
                continue
            if (
                index + 2 >= len(tokens)
                or tokens[index + 1].value != "("
                or tokens[index + 2].kind != "string"
            ):
                continue
            table = tokens[index + 2].value.strip()
            if not table:
                continue
            close = matching_index(tokens, index + 1, "(", ")")
            if close is None:
                continue
            receiver = tokens[index - 2]
            known_client = (
                receiver.kind == "identifier" and receiver.value in client_names
            )
            operation = "unknown"
            bounded = False
            end = min(len(tokens), close + 40)
            chain_cursor = close + 1
            while chain_cursor < end and tokens[chain_cursor].value not in {";", ","}:
                current = tokens[chain_cursor]
                if (
                    current.value == "."
                    and chain_cursor + 1 < end
                    and tokens[chain_cursor + 1].kind == "identifier"
                ):
                    name = tokens[chain_cursor + 1].value
                    lowered = name.lower()
                    if lowered in {"select", "insert", "update", "delete"}:
                        operation = lowered
                    if lowered in {"limit", "take", "first"}:
                        bounded = True
                    chain_cursor += 2
                    continue
                chain_cursor += 1
            if not known_client and operation == "unknown":
                continue
            queries.append(
                DbQuery(
                    operation=operation,
                    tables=(table,),
                    file=source.relative,
                    line=token.line,
                    source="supabase",
                    bounded=bounded,
                )
            )
    return tuple(queries)
