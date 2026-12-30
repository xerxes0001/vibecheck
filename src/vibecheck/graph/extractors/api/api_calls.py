"""API call extraction from JS and Python source files."""

from __future__ import annotations

import ast
from collections.abc import Iterable, Sequence

from vibecheck.filesystem import FileIndex, SourceFile
from vibecheck.graph.extractors.api.models import (
    _API_PATH,
    _HTTP_METHODS,
    _JS_SUFFIXES,
    _PYTHON_SUFFIXES,
    ApiCall,
    normalize_route_path,
)
from vibecheck.graph.extractors.auth import is_guard_name
from vibecheck.graph.extractors.js_lexer import Token, iter_tokens, matching_index
from vibecheck.graph.extractors.python import _python_nodes, dotted_name


def _method_from_js_arguments(
    arguments: Sequence[Token], default: str
) -> str:
    for index in range(len(arguments) - 2):
        if (
            arguments[index].kind in {"identifier", "string"}
            and arguments[index].value.lower() == "method"
            and arguments[index + 1].value == ":"
            and arguments[index + 2].kind == "string"
            and arguments[index + 2].value.upper() in _HTTP_METHODS
        ):
            return arguments[index + 2].value.upper()
    return default


def _js_api_calls(source: SourceFile, tokens: Sequence[Token]) -> list[ApiCall]:
    calls: list[ApiCall] = []
    for index, token in enumerate(tokens):
        if token.kind != "identifier":
            continue
        callee = ""
        method = "GET"
        call_index = index
        lowered = token.value.lower()
        if token.value == "fetch":
            callee = "fetch"
            call_index = index
        elif lowered in {"axios", "$", "jquery", "api"}:
            if (
                index + 2 >= len(tokens)
                or tokens[index + 1].value != "."
                or tokens[index + 2].kind != "identifier"
            ):
                continue
            verb = tokens[index + 2].value.lower()
            if verb not in {"get", "post", "put", "patch", "delete", "ajax"}:
                continue
            callee = f"{token.value}.{tokens[index + 2].value}"
            method = "GET" if verb == "ajax" else verb.upper()
            call_index = index + 2
        else:
            continue
        arguments = _call_arguments(tokens, call_index)
        raw_path = next(
            (
                argument.value
                for argument in arguments
                if argument.kind == "string" and argument.value.startswith("/")
            ),
            None,
        )
        if raw_path is None or raw_path.startswith(("http://", "https://")):
            continue
        if token.value == "fetch":
            method = _method_from_js_arguments(arguments, method)
        path = normalize_route_path(raw_path)
        if not _API_PATH.match(path):
            continue
        calls.append(
            ApiCall(
                file=source.relative,
                line=token.line,
                method=method,
                path=path,
                raw_path=raw_path,
                callee=callee,
            )
        )
    return calls


def _python_api_calls(source: SourceFile, nodes: Iterable[ast.AST]) -> list[ApiCall]:
    calls: list[ApiCall] = []
    for node in nodes:
        if not isinstance(node, ast.Call):
            continue
        callee = dotted_name(node.func)
        parts = callee.split(".")
        if (
            len(parts) != 2
            or parts[0] not in {"requests", "httpx", "api"}
            or parts[1].lower()
            not in {"get", "post", "put", "patch", "delete", "request"}
        ):
            continue
        if not node.args:
            continue
        raw = node.args[0]
        if not isinstance(raw, ast.Constant) or not isinstance(raw.value, str):
            continue
        raw_path = raw.value
        if not raw_path.startswith("/") or raw_path.startswith(("http://", "https://")):
            continue
        method = (
            "GET" if parts[1].lower() in {"get", "request"} else parts[1].upper()
        )
        path = normalize_route_path(raw_path)
        if not _API_PATH.match(path):
            continue
        calls.append(
            ApiCall(
                file=source.relative,
                line=node.lineno,
                method=method,
                path=path,
                raw_path=raw_path,
                callee=callee,
            )
        )
    return calls


def extract_api_calls(
    files: FileIndex, *, python_calls: Iterable[ApiCall] | None = None
) -> tuple[ApiCall, ...]:
    """Extract frontend and Python API client calls from indexed source."""
    if python_calls is None:
        python_calls = (
            call for source in files.iter_text(_PYTHON_SUFFIXES)
            for call in _python_api_calls(source, _python_nodes(source))
        )
    calls = list(python_calls)
    for source in files.iter_text(_JS_SUFFIXES):
        calls.extend(_js_api_calls(source, list(iter_tokens(source.text))))
    return tuple(
        sorted(
            calls,
            key=lambda call: (
                call.file,
                call.line,
                call.method,
                call.path,
                call.raw_path,
                call.callee,
            ),
        )
    )


def _object_property(tokens: Sequence[Token], key: str) -> str | None:
    lowered = key.lower()
    for index in range(len(tokens) - 2):
        if tokens[index].value.lower() == lowered and tokens[index + 1].value == ":":
            value = tokens[index + 2]
            if value.kind == "string":
                return value.value
    return None


def _object_methods(tokens: Sequence[Token]) -> set[str]:
    methods: set[str] = set()
    for index in range(len(tokens) - 2):
        if tokens[index].value.lower() != "method" or tokens[index + 1].value != ":":
            continue
        cursor = index + 2
        if tokens[cursor].kind == "string":
            if tokens[cursor].value.upper() in _HTTP_METHODS:
                methods.add(tokens[cursor].value.upper())
        elif tokens[cursor].value == "[":
            close = matching_index(tokens, cursor, "[", "]")
            if close is not None:
                methods.update(
                    item.value.upper() for item in tokens[cursor + 1 : close]
                    if item.kind == "string" and item.value.upper() in _HTTP_METHODS
                )
    return methods


def _object_identifier(tokens: Sequence[Token], key: str) -> str | None:
    lowered = key.lower()
    for index in range(len(tokens) - 2):
        if tokens[index].value.lower() == lowered and tokens[index + 1].value == ":":
            value = tokens[index + 2]
            if value.kind == "identifier":
                return value.value
    return None


def _call_arguments(tokens: Sequence[Token], call_index: int) -> list[Token]:
    open_index = next(
        (index for index in range(call_index + 1, min(len(tokens), call_index + 4))
         if tokens[index].value == "("),
        None,
    )
    if open_index is None:
        return []
    close_index = matching_index(tokens, open_index, "(", ")")
    return list(tokens[open_index + 1 : close_index]) if close_index is not None else []


def _route_call_arguments(tokens: Sequence[Token], method_index: int) -> tuple[list[Token], str | None]:
    arguments = _call_arguments(tokens, method_index)
    segments = _top_level_segments(arguments)
    path = segments[0][0].value if segments and len(segments[0]) == 1 and segments[0][0].kind == "string" else None
    return arguments, path


def _call_close_line(tokens: Sequence[Token], call_index: int) -> int:
    open_index = next(
        (index for index in range(call_index + 1, min(len(tokens), call_index + 4))
         if tokens[index].value == "("),
        None,
    )
    if open_index is None:
        return tokens[call_index].line if call_index < len(tokens) else 1
    close_index = matching_index(tokens, open_index, "(", ")")
    if close_index is None:
        return tokens[call_index].line if call_index < len(tokens) else 1
    return tokens[close_index].line


def _top_level_segments(tokens: Sequence[Token]) -> list[list[Token]]:
    segments: list[list[Token]] = [[]]
    depth = 0
    for token in tokens:
        if token.value in {"(", "[", "{"}:
            depth += 1
        elif token.value in {")", "]", "}"}:
            depth = max(0, depth - 1)
        if token.value == "," and depth == 0:
            segments.append([])
        else:
            segments[-1].append(token)
    return segments


def _handler_names(tokens: Sequence[Token]) -> list[str]:
    names: list[str] = []
    for segment in _top_level_segments(tokens):
        if len(segment) != 1 or segment[0].kind != "identifier":
            continue
        name = segment[0].value
        if name not in {"req", "res", "request", "reply"} and not is_guard_name(name):
            names.append(name)
    return names
