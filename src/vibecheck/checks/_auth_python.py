"""Python AST helpers for auth/session detection."""

from __future__ import annotations

import ast
import re
from collections.abc import Sequence
from itertools import pairwise

from vibecheck.graph.extractors._python_bridge import dotted_name
from vibecheck.redaction import mask_secret, redact_text

_JS_SUFFIXES = frozenset({".js", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".mjs", ".cjs", ".vue", ".svelte"})
_SENSITIVE_AUTH_VARIABLE = re.compile(
    r"(?:token|password|passwd|passcode|secret|api[_-]?key|credential)",
    re.IGNORECASE,
)
_LOCALHOST_URL = re.compile(
    r"https?://(?:localhost|127\.0\.0\.1|0\.0\.0\.0)(?::\d{1,5})?(?:/|\b)",
    re.IGNORECASE,
)
_FRONTEND_DIRS = frozenset(
    {"components", "pages", "app", "frontend", "client", "public"}
)
_BACKEND_DIRS = frozenset({"server", "backend", "api"})


def _masked_source_line(
    lines: Sequence[str], line: int, literals: Sequence[str]
) -> str:
    snippet = lines[line - 1].strip() if 0 < line <= len(lines) else ""
    for literal in literals:
        if literal:
            snippet = snippet.replace(literal, mask_secret(literal))
    return redact_text(snippet)[:400]


def _is_python_cookie_call(node: ast.Call) -> bool:
    name = dotted_name(node.func).lower()
    return name.endswith(("set_cookie", "set_signed_cookie", "setcookie"))


def _constant_bool(node: ast.AST) -> bool | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, bool):
        return node.value
    return None


def _constant_str(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _dict_literal(node: ast.Dict) -> dict[str, ast.AST]:
    values: dict[str, ast.AST] = {}
    for key, value in zip(node.keys, node.values, strict=True):
        if isinstance(key, ast.Constant) and isinstance(key.value, str):
            values[key.value.lower()] = value
    return values


def _python_mock_comparison(node: ast.Compare) -> str | None:
    operands = [node.left, *node.comparators]
    for left, right in pairwise(operands):
        for name_node, value_node in ((left, right), (right, left)):
            literal = _constant_str(value_node)
            name = dotted_name(name_node)
            if literal is None or not name:
                continue
            last_segment = name.rsplit(".", 1)[-1].lower()
            if _SENSITIVE_AUTH_VARIABLE.search(last_segment):
                return literal
            if last_segment in {"user", "role"} and literal.lower() in {
                "admin",
                "root",
            }:
                return literal
    return None


def _python_jwt_dict(node: ast.Dict) -> bool:
    values = _dict_literal(node)
    for key in ("verify_signature", "verifysignature"):
        if key in values and _constant_bool(values[key]) is False:
            return True
    for key in ("alg", "algorithm", "algorithms"):
        value = values.get(key)
        literal = _constant_str(value)
        if literal and literal.lower() == "none":
            return True
        if isinstance(value, (ast.List, ast.Tuple)) and any(
            (_constant_str(item) or "").lower() == "none" for item in value.elts
        ):
            return True
    return False


def _python_jwt_call(node: ast.Call) -> bool:
    for keyword in node.keywords:
        if keyword.arg == "verify_signature" and _constant_bool(keyword.value) is False:
            return True
        if (
            keyword.arg == "algorithms"
            and isinstance(keyword.value, (ast.List, ast.Tuple))
            and any(
                (_constant_str(item) or "").lower() == "none"
                for item in keyword.value.elts
            )
        ):
            return True
    return False


def _python_cookie_reasons(node: ast.Call) -> tuple[list[str], str | None]:
    reasons: list[str] = []
    name: str | None = None
    if node.args:
        name = _constant_str(node.args[0])
    values: dict[str, ast.AST] = {}
    for keyword in node.keywords:
        if keyword.arg:
            values[keyword.arg.lower()] = keyword.value
    if name is None and "key" in values:
        name = _constant_str(values["key"])
    http_only = values.get("httponly", values.get("http_only"))
    secure = values.get("secure")
    same_site = values.get("samesite", values.get("same_site"))
    if http_only is not None and _constant_bool(http_only) is False:
        reasons.append("HttpOnly is disabled")
    if secure is not None and _constant_bool(secure) is False:
        reasons.append("Secure is disabled")
    if (
        _constant_str(same_site) is not None
        and (_constant_str(same_site) or "").lower() == "none"
        and _constant_bool(secure) is not True
    ):
        reasons.append("SameSite=None is used without Secure")
    return reasons, name


def _python_admin_fallback(node: ast.Assign) -> bool:
    if not isinstance(node.value, ast.Dict):
        return False
    target_names = [
        target.id
        for target in node.targets
        if isinstance(target, ast.Name)
    ]
    if not any(
        any(word in name.lower() for word in ("user", "admin", "auth", "role"))
        for name in target_names
    ):
        return False
    values = _dict_literal(node.value)
    for key, value_node in values.items():
        if key in {"role", "is_admin", "isadmin"}:
            literal = _constant_str(value_node)
            if literal and literal.lower() in {"admin", "root", "owner"}:
                return True
            if _constant_bool(value_node) is True:
                return True
    return False


