"""Shared provider and outbound HTTP call extraction."""

from __future__ import annotations

from vibecheck.filesystem import FileIndex
from vibecheck.graph.extractors.js_lexer import iter_tokens
from vibecheck.graph.extractors.python import parse_python
from vibecheck.graph.extractors.service_js import (
    _js_calls,
    first_service_line,
    js_provider_aliases,
    js_service_calls,
)
from vibecheck.graph.extractors.service_models import ExternalCall, ServiceCall
from vibecheck.graph.extractors.service_providers import _JS_SUFFIXES
from vibecheck.graph.extractors.service_python import (
    _python_alias_map,
    _python_calls,
    python_provider_aliases,
    python_service_calls,
)


def extract_service_calls(files: FileIndex) -> tuple[ServiceCall, ...]:
    """Extract all provider and outbound HTTP service calls."""
    calls: list[ServiceCall] = []
    for source in files.iter_text((".py",)):
        tree = parse_python(source)
        if tree is None:
            continue
        aliases = _python_alias_map(tree)
        for service_call, _ in _python_calls(tree, aliases):
            calls.append(
                ServiceCall(
                    service=service_call.service,
                    callee=service_call.callee,
                    file=source.relative,
                    line=service_call.line,
                    symbol=service_call.symbol,
                    timeout_seconds=service_call.timeout_seconds,
                    confidence=service_call.confidence,
                )
            )
    for source in files.iter_text(_JS_SUFFIXES):
        tokens = list(iter_tokens(source.text))
        for service_call, _ in _js_calls(tokens):
            calls.append(
                ServiceCall(
                    service=service_call.service,
                    callee=service_call.callee,
                    file=source.relative,
                    line=service_call.line,
                    symbol=service_call.symbol,
                    timeout_seconds=service_call.timeout_seconds,
                    confidence=service_call.confidence,
                )
            )
    return tuple(
        sorted(
            calls,
            key=lambda call: (
                call.file,
                call.line,
                call.service,
                call.callee,
                call.confidence.value,
            ),
        )
    )


def extract_external_calls(files: FileIndex) -> tuple[ExternalCall, ...]:
    """Extract outbound service calls with host evidence."""
    calls: list[ExternalCall] = []
    for source in files.iter_text((".py",)):
        tree = parse_python(source)
        if tree is None:
            continue
        aliases = _python_alias_map(tree)
        for _, external_call in _python_calls(tree, aliases):
            calls.append(
                ExternalCall(
                    service=external_call.service,
                    callee=external_call.callee,
                    file=source.relative,
                    line=external_call.line,
                    host=external_call.host,
                    symbol=external_call.symbol,
                    timeout_seconds=external_call.timeout_seconds,
                    confidence=external_call.confidence,
                )
            )
    for source in files.iter_text(_JS_SUFFIXES):
        tokens = list(iter_tokens(source.text))
        for _, external_call in _js_calls(tokens):
            calls.append(
                ExternalCall(
                    service=external_call.service,
                    callee=external_call.callee,
                    file=source.relative,
                    line=external_call.line,
                    host=external_call.host,
                    symbol=external_call.symbol,
                    timeout_seconds=external_call.timeout_seconds,
                    confidence=external_call.confidence,
                )
            )
    return tuple(
        sorted(
            calls,
            key=lambda call: (
                call.file,
                call.line,
                call.service,
                call.callee,
                call.confidence.value,
            ),
        )
    )


__all__ = [
    "ExternalCall",
    "ServiceCall",
    "extract_external_calls",
    "extract_service_calls",
    "first_service_line",
    "js_provider_aliases",
    "js_service_calls",
    "python_provider_aliases",
    "python_service_calls",
]
