"""API route/call models and path normalization."""

from __future__ import annotations

import re
from dataclasses import dataclass

from vibecheck.models import Confidence

_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"})
_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_JS_SUFFIXES = (".js", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".mjs", ".cjs")
_PYTHON_SUFFIXES = (".py",)
_API_PATH = re.compile(r"^/[a-z0-9_-]+/[a-z0-9_./:{}-]*", re.IGNORECASE)
_PARAM_SEGMENT = re.compile(r"\{[^}/]+\}")
_TEMPLATE_SEGMENT = re.compile(r"\$\{[^}]+\}")
_COLON_SEGMENT = re.compile(r"(^|/):([A-Za-z_][A-Za-z0-9_]*)")


@dataclass(frozen=True, slots=True, kw_only=True)
class RouteDef:
    file: str
    line: int
    end_line: int
    path: str
    methods: tuple[str, ...]
    framework: str
    handler_symbol: str | None = None
    guards: tuple[str, ...] = ()
    confidence: Confidence = Confidence.HIGH


@dataclass(frozen=True, slots=True, kw_only=True)
class ApiCall:
    file: str
    line: int
    method: str
    path: str
    raw_path: str
    callee: str
    confidence: Confidence = Confidence.HIGH


def normalize_route_path(path: str) -> str:
    """Normalize a route path without losing named parameters."""
    cleaned = path.strip().split("?", 1)[0].split("#", 1)[0].replace("\\", "/")
    cleaned = _TEMPLATE_SEGMENT.sub("{param}", cleaned)
    cleaned = _COLON_SEGMENT.sub(r"\1{\2}", cleaned)
    if not cleaned.startswith("/"):
        cleaned = f"/{cleaned}"
    while "//" in cleaned:
        cleaned = cleaned.replace("//", "/")
    if cleaned != "/":
        cleaned = cleaned.rstrip("/")
    return cleaned or "/"

