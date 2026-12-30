"""JavaScript provider and outbound call extraction."""

from __future__ import annotations

from collections.abc import Sequence

from vibecheck.graph.extractors.js_lexer import (
    Token,
    js_function_span_for,
    js_function_spans,
    matching_back,
    matching_index,
)
from vibecheck.graph.extractors.service_models import ExternalCall, ServiceCall
from vibecheck.graph.extractors.service_providers import (
    _GOOGLE_SDK_PREFIXES,
    _JS_HTTP_CLIENTS,
    _PROVIDER_CLASSES,
    _PROVIDER_ROOT_SERVICES,
    _host_from_url,
    _provider_from_local_name,
    _provider_from_module,
)
from vibecheck.models import Confidence


def _js_import_bindings(tokens: Sequence[Token], start: int, end: int) -> set[str]:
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
        if (
            token.value == "*"
            and cursor + 2 < end
            and tokens[cursor + 1].value == "as"
            and tokens[cursor + 2].kind == "identifier"
        ):
            bindings.add(tokens[cursor + 2].value)
            cursor += 3
            continue
        if token.kind == "identifier" and token.value not in {
            "as",
            "from",
            "type",
        } and (cursor + 1 >= end or tokens[cursor + 1].value != "as"):
            bindings.add(token.value)
        cursor += 1
    return bindings


def _js_alias_map(tokens: Sequence[Token]) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for index, token in enumerate(tokens):
        if token.kind != "identifier":
            continue
        previous = tokens[index - 1].value if index > 0 else ""
        if token.value == "import" and previous != ".":
            if index + 1 < len(tokens) and tokens[index + 1].value in {"(", "."}:
                continue
            from_index = next(
                (
                    cursor
                    for cursor in range(
                        index + 1, min(len(tokens), index + 100)
                    )
                    if tokens[cursor].value == "from"
                ),
                None,
            )
            if (
                from_index is not None
                and from_index + 1 < len(tokens)
                and tokens[from_index + 1].kind == "string"
            ):
                provider = _provider_from_module(
                    tokens[from_index + 1].value
                )
                if provider != "unknown":
                    for binding in _js_import_bindings(
                        tokens, index + 1, from_index
                    ):
                        aliases[binding.lower()] = provider
            continue
        if (
            token.value == "require"
            and previous != "."
            and index + 2 < len(tokens)
            and tokens[index + 1].value == "("
            and tokens[index + 2].kind == "string"
        ):
            provider = _provider_from_module(tokens[index + 2].value)
            if provider == "unknown":
                continue
            assignment = next(
                (
                    cursor
                    for cursor in range(index - 1, max(-1, index - 20), -1)
                    if tokens[cursor].value == "="
                ),
                None,
            )
            if assignment is None or assignment == 0:
                continue
            if tokens[assignment - 1].kind == "identifier":
                aliases[tokens[assignment - 1].value.lower()] = provider
            elif tokens[assignment - 1].value == "}":
                open_brace = matching_back(tokens, assignment - 1, "{", "}")
                if open_brace is not None:
                    for binding in _js_import_bindings(
                        tokens, open_brace, assignment - 1
                    ):
                        aliases[binding.lower()] = provider
    for index, token in enumerate(tokens):
        if token.kind != "identifier" or token.value not in _PROVIDER_CLASSES:
            continue
        if index + 1 >= len(tokens) or tokens[index + 1].value != "(":
            continue
        provider = _provider_from_local_name(token.value)
        if provider == "unknown":
            continue
        for back in range(index - 1, max(-1, index - 12), -1):
            if tokens[back].value == "=":
                candidate = tokens[back - 1] if back > 0 else None
                if candidate is not None and candidate.kind == "identifier":
                    aliases[candidate.value.lower()] = provider
                break
    return aliases


def js_provider_aliases(tokens: Sequence[Token]) -> set[str]:
    """Return JS variables initialized from a provider SDK class."""
    return set(_js_alias_map(tokens))


def _js_timeout(tokens: Sequence[Token], call_index: int) -> int | None:
    open_index = next(
        (index for index in range(call_index + 1, min(len(tokens), call_index + 4)) if tokens[index].value == "("),
        None,
    )
    if open_index is None:
        return None
    close_index = matching_index(tokens, open_index, "(", ")")
    if close_index is None:
        return None
    for index in range(open_index + 1, close_index - 2):
        if (
            tokens[index].value.lower() == "timeout"
            and tokens[index + 1].value == ":"
            and tokens[index + 2].kind == "number"
        ):
            raw = tokens[index + 2].value
            try:
                seconds = int(float(raw))
            except ValueError:
                continue
            return seconds if seconds >= 0 else None
    return None


def _js_call_arguments(tokens: Sequence[Token], call_index: int) -> list[Token]:
    open_index = next(
        (
            index
            for index in range(call_index + 1, min(len(tokens), call_index + 4))
            if tokens[index].value == "("
        ),
        None,
    )
    if open_index is None:
        return []
    close_index = matching_index(tokens, open_index, "(", ")")
    if close_index is None:
        return []
    return list(tokens[open_index + 1 : close_index])


def _js_dotted_callee(tokens: Sequence[Token], start: int) -> str:
    parts = [tokens[start].value]
    cursor = start + 1
    while (
        cursor + 1 < len(tokens)
        and tokens[cursor].value == "."
        and tokens[cursor + 1].kind == "identifier"
    ):
        parts.append(tokens[cursor + 1].value)
        cursor += 2
    return ".".join(parts)


def _js_calls(tokens: Sequence[Token], aliases: set[str] | None = None) -> list[tuple[ServiceCall, ExternalCall]]:
    alias_map = _js_alias_map(tokens)
    for alias in aliases or ():
        provider = _provider_from_local_name(alias)
        if provider != "unknown":
            alias_map.setdefault(alias.lower(), provider)
    function_spans = js_function_spans(tokens)
    calls: list[tuple[ServiceCall, ExternalCall]] = []
    consumed: set[int] = set()
    for index, token in enumerate(tokens):
        if index in consumed or token.kind != "identifier":
            continue
        lowered = token.value.lower()
        next_value = tokens[index + 1].value if index + 1 < len(tokens) else ""
        span = js_function_span_for(function_spans, index)
        symbol = span.symbol if span is not None else None
        provider = "unknown"
        if (
            token.value in _PROVIDER_CLASSES and next_value in {".", "("}
        ) or (
            lowered in _PROVIDER_ROOT_SERVICES and next_value == "."
        ):
            provider = _provider_from_local_name(token.value)
        elif token.value == "google" and next_value == ".":
            callee = _js_dotted_callee(tokens, index)
            if callee.startswith(tuple(f"{prefix}." for prefix in _GOOGLE_SDK_PREFIXES)):
                provider = "gemini"
        if provider != "unknown":
            callee = token.value if next_value == "(" else _js_dotted_callee(tokens, index)
            timeout = _js_timeout(tokens, index)
            calls.append(
                (
                    ServiceCall(
                        service=provider,
                        callee=callee,
                        file="",
                        line=token.line,
                        symbol=symbol,
                        timeout_seconds=timeout,
                        confidence=Confidence.HIGH,
                    ),
                    ExternalCall(
                        service=provider,
                        callee=callee,
                        file="",
                        line=token.line,
                        symbol=symbol,
                        timeout_seconds=timeout,
                        confidence=Confidence.HIGH,
                    ),
                )
            )
            continue
        provider = alias_map.get(lowered, "unknown")
        if provider != "unknown" and next_value in {".", "("}:
            callee = _js_dotted_callee(tokens, index)
            timeout = _js_timeout(tokens, index)
            calls.append(
                (
                    ServiceCall(
                        service=provider,
                        callee=callee,
                        file="",
                        line=token.line,
                        symbol=symbol,
                        timeout_seconds=timeout,
                        confidence=Confidence.HIGH,
                    ),
                    ExternalCall(
                        service=provider,
                        callee=callee,
                        file="",
                        line=token.line,
                        host="",
                        symbol=symbol,
                        timeout_seconds=timeout,
                        confidence=Confidence.HIGH,
                    ),
                )
            )
            continue
        if lowered not in _JS_HTTP_CLIENTS:
            continue
        callee_start = index
        if lowered == "axios" and next_value == "." and index + 2 < len(tokens):
            callee_start = index + 2
            callee = f"{token.value}.{tokens[index + 2].value}"
        else:
            callee = token.value
        arguments = _js_call_arguments(tokens, callee_start)
        first_string = next(
            (item.value for item in arguments if item.kind == "string"), None
        )
        if first_string is not None:
            host = _host_from_url(first_string)
            if not host:
                continue
            service = host
            confidence = Confidence.MEDIUM
        else:
            if not arguments:
                continue
            service = "http"
            host = ""
            confidence = Confidence.LOW
        timeout = _js_timeout(tokens, callee_start)
        calls.append(
            (
                ServiceCall(
                    service=service,
                    callee=callee,
                    file="",
                    line=token.line,
                    symbol=symbol,
                    timeout_seconds=timeout,
                    confidence=confidence,
                ),
                ExternalCall(
                    service=service,
                    callee=callee,
                    file="",
                    line=token.line,
                    host=host,
                    symbol=symbol,
                    timeout_seconds=timeout,
                    confidence=confidence,
                ),
            )
        )
        consumed.add(index)
    return calls


def js_service_calls(tokens: Sequence[Token], aliases: set[str]) -> tuple[ServiceCall, ...]:
    """Extract provider or HTTP calls from a JS/TS token stream."""
    return tuple(item[0] for item in _js_calls(tokens, aliases))


def first_service_line(tokens: Sequence[Token], aliases: set[str]) -> int | None:
    """Return the first line with a provider or outbound HTTP call."""
    calls = _js_calls(tokens, aliases)
    return min((item[0].line for item in calls), default=None)
