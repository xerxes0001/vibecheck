"""Python route extraction."""

from __future__ import annotations

import ast
from collections.abc import Sequence

from vibecheck.filesystem import SourceFile
from vibecheck.graph.extractors._python_bridge import dotted_name, parse_python
from vibecheck.graph.extractors.api.models import (
    _HTTP_METHODS,
    RouteDef,
    normalize_route_path,
)
from vibecheck.graph.extractors.auth import python_guards


def _is_router_receiver(name: str) -> bool:
    lowered = name.lower()
    return lowered in {"app", "server", "fastify"} or "router" in lowered


def python_decorator_route(decorator: ast.AST) -> tuple[set[str], str | None]:
    """Return methods and literal route path declared by a Python decorator."""
    methods: set[str] = set()
    route_path: str | None = None
    name = dotted_name(
        decorator.func if isinstance(decorator, ast.Call) else decorator
    )
    lowered = name.lower()
    if lowered.endswith((".get", ".post", ".put", ".patch", ".delete")):
        methods.add(lowered.rsplit(".", 1)[1].upper())
    if lowered.endswith(("require_post", "require_get", "require_safe")):
        methods.add(lowered.rsplit(".", 1)[1].split("_", 1)[1].upper())
    if isinstance(decorator, ast.Call):
        for argument in decorator.args:
            if (
                isinstance(argument, ast.Constant)
                and isinstance(argument.value, str)
                and argument.value.startswith("/")
            ):
                route_path = argument.value
                break
        if "route" in lowered or "api_view" in lowered or "action" in lowered:
            for keyword in decorator.keywords:
                if keyword.arg != "methods":
                    continue
                if isinstance(keyword.value, (ast.List, ast.Tuple, ast.Set)):
                    for element in keyword.value.elts:
                        if isinstance(element, ast.Constant) and isinstance(
                            element.value, str
                        ):
                            methods.add(element.value.upper())
            if (
                isinstance(decorator.args[0], (ast.List, ast.Tuple))
                if decorator.args
                else False
            ):
                for element in decorator.args[0].elts:
                    if isinstance(element, ast.Constant) and isinstance(
                        element.value, str
                    ):
                        methods.add(element.value.upper())
    return methods, route_path


def python_request_methods(node: ast.AST) -> set[str]:
    """Return literal HTTP method checks found inside a Python handler."""
    methods: set[str] = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Attribute) and child.attr.upper() in _HTTP_METHODS:
            methods.add(child.attr.upper())
        if not isinstance(child, ast.Compare):
            continue
        names = [
            dotted_name(child.left),
            *(dotted_name(item) for item in child.comparators),
        ]
        if not any("method" in name.lower() for name in names):
            continue
        for comparator in child.comparators:
            if (
                isinstance(comparator, ast.Constant)
                and isinstance(comparator.value, str)
                and comparator.value.upper() in _HTTP_METHODS
            ):
                methods.add(comparator.value.upper())
    return methods


def django_url_views(sources: Sequence[SourceFile]) -> dict[str, str]:
    """Map Django view symbols to their literal URL paths."""
    views: dict[str, str] = {}
    for source in sources:
        tree = parse_python(source)
        if tree is None:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = dotted_name(node.func).lower()
            if not name.endswith(("path", "re_path", "url")):
                continue
            if len(node.args) < 2:
                continue
            view_name = dotted_name(node.args[1])
            if not view_name:
                continue
            if not isinstance(node.args[0], ast.Constant) or not isinstance(
                node.args[0].value, str
            ):
                continue
            views[view_name.rsplit(".", 1)[-1]] = node.args[0].value
    return views


def _python_marks_guard(node: ast.AST, *, file: str) -> list[str]:
    return list(
        dict.fromkeys(guard.name for guard in python_guards(node, file=file))
    )


def _python_framework(
    decorator_names: Sequence[str], django: bool
) -> str:
    if django:
        return "django"
    lowered = [name.lower() for name in decorator_names]
    if any("api_view" in name or name.endswith(".route") for name in lowered):
        return "flask"
    if any(
        name.endswith((".get", ".post", ".put", ".patch", ".delete"))
        for name in lowered
    ):
        return "fastapi"
    return "unknown"


def _extract_python_routes(sources: Sequence[SourceFile]) -> list[RouteDef]:
    django_views = django_url_views(sources)
    routes: list[RouteDef] = []
    for source in sources:
        tree = parse_python(source)
        if tree is None:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            methods: set[str] = set()
            route_path: str | None = None
            decorator_names: list[str] = []
            for decorator in node.decorator_list:
                decorator_names.append(
                    dotted_name(
                        decorator.func if isinstance(decorator, ast.Call) else decorator
                    )
                )
                decorator_methods, decorator_path = python_decorator_route(decorator)
                methods.update(decorator_methods)
                if decorator_path is not None:
                    route_path = decorator_path
            django = node.name in django_views
            if django:
                methods.update(python_request_methods(node))
                route_path = django_views[node.name]
            if not methods and route_path is None:
                continue
            if route_path is None:
                continue
            if not methods:
                methods.add("GET")
            routes.append(
                RouteDef(
                    file=source.relative,
                    line=node.lineno,
                    end_line=node.end_lineno or node.lineno,
                    path=normalize_route_path(route_path),
                    methods=tuple(sorted(methods)),
                    framework=_python_framework(decorator_names, django),
                    handler_symbol=node.name,
                    guards=tuple(_python_marks_guard(node, file=source.relative)),
                )
            )
    return routes

