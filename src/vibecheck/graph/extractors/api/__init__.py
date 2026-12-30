"""Shared route-definition and API-call extraction for checks and RepoGraph."""

from __future__ import annotations

from collections.abc import Iterable

from vibecheck.filesystem import FileIndex
from vibecheck.graph.extractors.api.api_calls import extract_api_calls
from vibecheck.graph.extractors.api.js_routes import _extract_js_routes
from vibecheck.graph.extractors.api.models import (
    _JS_SUFFIXES,
    _PYTHON_SUFFIXES,
    ApiCall,
    RouteDef,
    normalize_route_path,
)
from vibecheck.graph.extractors.api.python_routes import (
    _extract_python_routes,
    django_url_views,
    python_decorator_route,
    python_request_methods,
)


def extract_routes(
    files: FileIndex, *, python_routes: Iterable[RouteDef] | None = None
) -> tuple[RouteDef, ...]:
    """Extract all recognized Python and JavaScript route definitions."""
    if python_routes is None:
        python_routes = _extract_python_routes(list(files.iter_text(_PYTHON_SUFFIXES)))
    routes = list(python_routes)
    routes.extend(_extract_js_routes(list(files.iter_text(_JS_SUFFIXES))))
    return tuple(
        sorted(
            routes,
            key=lambda route: (
                route.file,
                route.line,
                route.path,
                route.methods,
                route.framework,
                route.handler_symbol or "",
            ),
        )
    )


__all__ = [
    "ApiCall",
    "RouteDef",
    "django_url_views",
    "extract_api_calls",
    "extract_routes",
    "normalize_route_path",
    "python_decorator_route",
    "python_request_methods",
]
