"""Python provider and outbound call extraction."""

from __future__ import annotations

import ast
from collections.abc import Iterable

from vibecheck.graph.extractors._python_bridge import dotted_name
from vibecheck.graph.extractors.service_models import ExternalCall, ServiceCall
from vibecheck.graph.extractors.service_providers import (
    _HTTP_VERBS,
    _host_from_url,
    _provider_for_callee,
    _provider_from_local_name,
    _provider_from_module,
)
from vibecheck.models import Confidence


def _python_alias_map(nodes: Iterable[ast.AST]) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in nodes:
        if isinstance(node, ast.Import):
            for alias in node.names:
                provider = _provider_from_module(alias.name)
                if provider != "unknown" and alias.asname:
                    aliases[alias.asname.lower()] = provider
        elif isinstance(node, ast.ImportFrom) and node.module:
            provider = _provider_from_module(node.module)
            if node.module.lower() == "google":
                for alias in node.names:
                    if alias.name.lower() in {"genai", "generativeai"}:
                        local = alias.asname or alias.name
                        aliases[local.lower()] = "gemini"
            elif provider != "unknown":
                for alias in node.names:
                    if alias.name == "*":
                        continue
                    local = alias.asname or alias.name
                    aliases[local.lower()] = provider
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            value = node.value
            if not isinstance(value, ast.Call):
                continue
            provider = _provider_for_callee(dotted_name(value.func), aliases)
            if provider == "unknown":
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Name):
                    aliases[target.id.lower()] = provider
    return aliases


def python_provider_aliases(tree: ast.Module) -> set[str]:
    """Return local variable/import aliases that refer to provider SDKs."""
    return set(_python_alias_map(ast.walk(tree)))


def _python_timeout(call: ast.Call) -> int | None:
    for keyword in call.keywords:
        if keyword.arg != "timeout":
            continue
        value = keyword.value
        if (
            isinstance(value, ast.Constant)
            and isinstance(value.value, (int, float))
            and not isinstance(value.value, bool)
            and value.value >= 0
        ):
            return int(value.value)
    return None


def _iter_python_calls(
    node: ast.AST,
    symbol: str | None = None,
) -> list[tuple[ast.Call, str | None]]:
    current_symbol = (
        node.name
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        else symbol
    )
    calls: list[tuple[ast.Call, str | None]] = []
    for child in ast.iter_child_nodes(node):
        calls.extend(_iter_python_calls(child, current_symbol))
    if isinstance(node, ast.Call):
        calls.append((node, current_symbol))
    return calls


def _python_calls(
    node: ast.AST,
    aliases: dict[str, str],
) -> list[tuple[ServiceCall, ExternalCall]]:
    calls: list[tuple[ServiceCall, ExternalCall]] = []
    for child, symbol in _iter_python_calls(node):
        callee = dotted_name(child.func)
        if not callee:
            continue
        lowered = callee.lower()
        head = lowered.split(".", 1)[0]
        service = _provider_for_callee(callee, aliases)
        host = ""
        confidence = Confidence.HIGH
        if not service or service == "unknown":
            if head in {"requests", "httpx", "aiohttp"}:
                parts = lowered.split(".")
                if len(parts) < 2 or parts[1] not in _HTTP_VERBS:
                    continue
                if child.args and isinstance(child.args[0], ast.Constant) and isinstance(
                    child.args[0].value, str
                ):
                    raw_url = child.args[0].value
                    host = _host_from_url(raw_url)
                    if not host or raw_url.startswith("/"):
                        continue
                    service = host
                    confidence = Confidence.MEDIUM
                else:
                    service = "http"
                    confidence = Confidence.LOW
            else:
                continue
        timeout = _python_timeout(child)
        calls.append(
            (
                ServiceCall(
                    service=service,
                    callee=callee,
                    file="",
                    line=child.lineno,
                    symbol=symbol,
                    timeout_seconds=timeout,
                    confidence=confidence,
                ),
                ExternalCall(
                    service=service,
                    callee=callee,
                    file="",
                    line=child.lineno,
                    host=host,
                    symbol=symbol,
                    timeout_seconds=timeout,
                    confidence=confidence,
                ),
            )
        )
    return calls


def python_service_calls(
    node: ast.AST, aliases: set[str]
) -> tuple[ServiceCall, ...]:
    """Extract provider or HTTP calls from a Python subtree."""
    alias_map = (
        _python_alias_map(ast.walk(node))
        if isinstance(node, ast.Module)
        else {
            name.lower(): provider
            for name in aliases
            if (provider := _provider_from_local_name(name)) != "unknown"
        }
    )
    return tuple(item[0] for item in _python_calls(node, alias_map))
