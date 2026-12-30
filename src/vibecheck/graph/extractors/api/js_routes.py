"""JavaScript route extraction."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import PurePosixPath

from vibecheck.filesystem import SourceFile
from vibecheck.graph.extractors.api.api_calls import (
    _call_close_line,
    _handler_names,
    _object_identifier,
    _object_methods,
    _object_property,
    _route_call_arguments,
)
from vibecheck.graph.extractors.api.models import (
    _HTTP_METHODS,
    RouteDef,
    normalize_route_path,
)
from vibecheck.graph.extractors.api.python_routes import _is_router_receiver
from vibecheck.graph.extractors.auth import js_guards
from vibecheck.graph.extractors.js_lexer import (
    Token,
    iter_tokens,
    js_function_spans,
    matching_back,
    matching_index,
)


def _function_body(tokens: Sequence[Token], name: str) -> list[Token]:
    for index, token in enumerate(tokens):
        if token.kind != "identifier" or token.value != name:
            continue
        previous = tokens[index - 1].value if index > 0 else ""
        following = tokens[index + 1].value if index + 1 < len(tokens) else ""
        if previous == "function" or previous in {"const", "let", "var"} or following == "=":
            search_start = index + 1
            arrow = next((cursor for cursor in range(index + 1, min(len(tokens), index + 35)) if tokens[cursor].value == "=>"), None)
            if arrow is None:
                paren = next((cursor for cursor in range(search_start, min(len(tokens), index + 10)) if tokens[cursor].value == "("), None)
                if paren is None:
                    continue
                close = matching_index(tokens, paren, "(", ")")
                search_start = close + 1 if close is not None else paren + 1
            else:
                search_start = arrow + 1
            brace = next((cursor for cursor in range(search_start, min(len(tokens), search_start + 12)) if tokens[cursor].value == "{"), None)
            if brace is None:
                continue
            end = matching_index(tokens, brace, "{", "}")
            if end is not None:
                return list(tokens[brace + 1 : end])
    return []


def _js_global_middleware(tokens: Sequence[Token]) -> list[Token]:
    middleware: list[Token] = []
    for index, token in enumerate(tokens):
        if (token.kind == "identifier" and token.value == "use" and index >= 2
                and tokens[index - 1].value == "." and tokens[index - 2].kind == "identifier"
                and _is_router_receiver(tokens[index - 2].value)):
            open_index = next((cursor for cursor in range(index + 1, min(len(tokens), index + 4)) if tokens[cursor].value == "("), None)
            if open_index is None:
                continue
            close_index = matching_index(tokens, open_index, "(", ")")
            if close_index is not None:
                middleware.extend(tokens[index - 2 : close_index + 1])
    return middleware


def _js_route_guards(tokens: Sequence[Token]) -> tuple[str, ...]:
    return tuple(sorted({guard.name for guard in js_guards(tokens, file="")}))


def _is_route_chain_receiver(tokens: Sequence[Token], close_index: int) -> bool:
    open_index = matching_back(tokens, close_index, "(", ")")
    if open_index is None or open_index < 3:
        return False
    receiver = tokens[open_index - 3]
    route_name = tokens[open_index - 1]
    return (
        tokens[open_index - 2].value == "."
        and route_name.value == "route"
        and receiver.kind == "identifier"
        and _is_router_receiver(receiver.value)
    )


def _js_route_path(relative: str, framework: str) -> str:
    path = PurePosixPath(relative)
    parts = list(path.parts)
    if framework == "next-app":
        anchor = "app" if "app" in parts else ""
        start = parts.index(anchor) + 1 if anchor else 0
        route_parts = parts[start:-1]
    else:
        anchor = "pages" if "pages" in parts else ""
        start = parts.index(anchor) + 1 if anchor else 0
        route_parts = [*parts[start:-1], path.stem]
        if route_parts and route_parts[-1] == "index":
            route_parts.pop()
    converted: list[str] = []
    for part in route_parts:
        if part.startswith("(") and part.endswith(")"):
            continue
        if part.startswith("[...") and part.endswith("]"):
            converted.append("{" + part[4:-1] + "}")
        elif part.startswith("[") and part.endswith("]"):
            converted.append("{" + part[1:-1] + "}")
        else:
            converted.append(part)
    return normalize_route_path("/" + "/".join(converted))


def _next_app_routes(source: SourceFile, tokens: Sequence[Token]) -> list[RouteDef]:
    route_path = _js_route_path(source.relative, "next-app")
    function_spans = {
        span.start_index: span for span in js_function_spans(tokens)
    }
    methods: list[tuple[str, int, int, int]] = []
    seen: set[str] = set()
    for index, token in enumerate(tokens):
        if (
            token.kind != "identifier"
            or token.value not in _HTTP_METHODS
            or token.value in seen
        ):
            continue
        previous_values = {
            candidate.value
            for candidate in tokens[max(0, index - 4) : index]
        }
        following_values = {
            candidate.value for candidate in tokens[index + 1 : index + 4]
        }
        if "function" in previous_values or (
            "export" in previous_values
            and ("=" in previous_values or "=" in following_values)
        ):
            span = function_spans.get(index)
            end_line = (
                span.end_line
                if span is not None
                else (tokens[-1].line if tokens else token.line)
            )
            methods.append((token.value, token.line, end_line, index))
            seen.add(token.value)
    routes: list[RouteDef] = []
    for method, line, end_line, index in methods:
        span = function_spans.get(index)
        context = (
            list(tokens[span.start_index : span.end_index + 1])
            if span is not None
            else list(tokens)
        )
        routes.append(
            RouteDef(
                file=source.relative,
                line=line,
                end_line=end_line,
                path=route_path,
                methods=(method,),
                framework="next-app",
                handler_symbol=method,
                guards=_js_route_guards(context),
            )
        )
    return routes


def _next_pages_routes(source: SourceFile, tokens: Sequence[Token]) -> list[RouteDef]:
    route_path = _js_route_path(source.relative, "next-pages")
    methods: set[str] = set()
    method_lines: list[int] = []
    for index, token in enumerate(tokens):
        if token.kind != "string" or token.value.upper() not in _HTTP_METHODS:
            continue
        nearby = [item.value for item in tokens[max(0, index - 3) : index]]
        if "method" in [value.lower() for value in nearby] or any(
            value in {"===", "==", "!==", "!=", "in"} for value in nearby
        ):
            methods.add(token.value.upper())
            method_lines.append(token.line)
    if not methods:
        methods.add("GET")
    line = min(method_lines) if method_lines else (tokens[0].line if tokens else 1)
    return [
        RouteDef(
            file=source.relative,
            line=line,
            end_line=(tokens[-1].line if tokens else line),
            path=route_path,
            methods=tuple(sorted(methods)),
            framework="next-pages",
            handler_symbol="handler",
            guards=_js_route_guards(tokens),
        )
    ]


def _express_routes(source: SourceFile, tokens: Sequence[Token]) -> list[RouteDef]:
    routes: list[RouteDef] = []
    global_middleware = _js_global_middleware(tokens)
    function_spans = js_function_spans(tokens)
    for index, token in enumerate(tokens):
        if token.kind != "identifier" or token.value.lower() not in {
            "get",
            "post",
            "put",
            "patch",
            "delete",
            "all",
        }:
            continue
        if index == 0 or tokens[index - 1].value != ".":
            continue
        receiver_index = index - 2
        path_override = ""
        if (
            receiver_index >= 0
            and tokens[receiver_index].value == ")"
            and _is_route_chain_receiver(tokens, receiver_index)
        ):
            route_open = matching_back(tokens, receiver_index, "(", ")")
            if route_open is not None:
                path_override = next(
                    (
                        item.value
                        for item in tokens[route_open + 1 : receiver_index]
                        if item.kind == "string"
                    ),
                    "",
                )
        elif (
            receiver_index < 0
            or tokens[receiver_index].kind != "identifier"
            or not _is_router_receiver(tokens[receiver_index].value)
        ):
            continue
        arguments, path = _route_call_arguments(tokens, index)
        if path_override:
            path = path_override
        if path is None:
            continue
        handler_names = _handler_names(arguments)
        context_tokens = [*global_middleware, *arguments]
        end_line = _call_close_line(tokens, index)
        for span in function_spans:
            if span.symbol not in handler_names:
                continue
            context_tokens.extend(tokens[span.start_index : span.end_index + 1])
            end_line = max(end_line, span.end_line)
        routes.append(
            RouteDef(
                file=source.relative,
                line=token.line,
                end_line=end_line,
                path=normalize_route_path(path),
                methods=(token.value.upper(),),
                framework="express",
                handler_symbol=(handler_names[-1] if handler_names else None),
                guards=_js_route_guards(context_tokens),
            )
        )
    return routes


def _fastify_routes(source: SourceFile, tokens: Sequence[Token]) -> list[RouteDef]:
    routes: list[RouteDef] = []
    function_spans = js_function_spans(tokens)
    for index, token in enumerate(tokens):
        if (
            token.kind != "identifier"
            or token.value != "route"
            or index < 2
            or tokens[index - 1].value != "."
            or tokens[index - 2].kind != "identifier"
            or not _is_router_receiver(tokens[index - 2].value)
        ):
            continue
        arguments, _default_path = _route_call_arguments(tokens, index)
        if not arguments:
            continue
        path = _object_property(arguments, "url") or _object_property(
            arguments, "path"
        )
        methods = _object_methods(arguments)
        if not methods or path is None:
            continue
        context_tokens = list(arguments)
        handler = _object_identifier(arguments, "handler")
        end_line = _call_close_line(tokens, index)
        if handler:
            for span in function_spans:
                if span.symbol != handler:
                    continue
                context_tokens.extend(
                    tokens[span.start_index : span.end_index + 1]
                )
                end_line = max(end_line, span.end_line)
        routes.append(
            RouteDef(
                file=source.relative,
                line=token.line,
                end_line=end_line,
                path=normalize_route_path(path),
                methods=tuple(sorted(methods)),
                framework="fastify",
                handler_symbol=handler,
                guards=_js_route_guards(context_tokens),
            )
        )
    return routes


def _extract_js_routes(sources: Sequence[SourceFile]) -> list[RouteDef]:
    routes: list[RouteDef] = []
    for source in sources:
        tokens = list(iter_tokens(source.text))
        normalized = f"/{source.relative.replace(chr(92), '/')}"
        if (
            "/app/" in normalized
            and "/api/" in normalized
            and source.relative.rsplit("/", 1)[-1].startswith("route.")
        ):
            routes.extend(_next_app_routes(source, tokens))
        elif "/pages/api/" in normalized:
            routes.extend(_next_pages_routes(source, tokens))
        else:
            routes.extend(_fastify_routes(source, tokens))
            routes.extend(_express_routes(source, tokens))
    return routes

