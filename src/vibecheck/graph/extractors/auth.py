"""Auth and rate-limit guard evidence shared by route checks and graph."""

from __future__ import annotations

import ast
import re
from collections.abc import Sequence
from dataclasses import dataclass

from vibecheck.filesystem import FileIndex
from vibecheck.graph.extractors.js_lexer import Token, iter_tokens, matching_index
from vibecheck.graph.extractors.python import dotted_name, parse_python
from vibecheck.models import Confidence

_AUTH_WORDS = (
    "loginrequired",
    "login_required",
    "requireauth",
    "require_auth",
    "requires_auth",
    "jwtrequired",
    "jwt_required",
    "get_current_user",
    "current_user",
    "currentuser",
    "verifytoken",
    "verify_token",
    "verifyjwt",
    "verify_jwt",
    "getserversession",
    "getsession",
    "isauthenticated",
    "is_authenticated",
    "checkauth",
    "check_auth",
    "authenticate",
    "authenticated",
    "authentication",
    "authorize",
    "authorization",
    "authmiddleware",
    "auth_middleware",
    "authguard",
    "authrequired",
)
_RATE_WORDS = ("ratelimit", "rate_limit", "limiter", "throttle")
_JS_SUFFIXES = (".js", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".mjs", ".cjs")


@dataclass(frozen=True, slots=True, kw_only=True)
class GuardEvidence:
    name: str
    kind: str
    file: str
    line: int
    confidence: Confidence = Confidence.HIGH


def normalize_guard_name(name: str) -> str:
    """Normalize punctuation and case for guard-name matching."""
    return re.sub(r"[^a-z0-9_]", "", name.lower())


def is_guard_name(name: str) -> bool:
    """Return whether *name* looks like auth or rate-limit middleware."""
    normalized = normalize_guard_name(name)
    if any(word in normalized for word in _AUTH_WORDS):
        return True
    if any(word in normalized for word in _RATE_WORDS):
        return True
    return normalized in {
        "auth",
        "authn",
        "authz",
        "guard",
        "jwt",
        "permission_required",
        "session",
    }


def _guard_kind(name: str) -> str:
    normalized = normalize_guard_name(name)
    if any(word in normalized for word in _RATE_WORDS):
        return "rate_limit"
    return "auth"


def _evidence(name: str, node: ast.AST, *, file: str) -> GuardEvidence | None:
    if not name or not is_guard_name(name):
        return None
    line = getattr(node, "lineno", None)
    return GuardEvidence(
        name=name,
        kind=_guard_kind(name),
        file=file,
        line=line if isinstance(line, int) and line >= 1 else 1,
    )


def python_guards(node: ast.AST, *, file: str) -> tuple[GuardEvidence, ...]:
    """Extract guard evidence from one Python handler or subtree."""
    evidence: list[GuardEvidence] = []
    for decorator in getattr(node, "decorator_list", ()):
        decorator_name = dotted_name(
            decorator.func if isinstance(decorator, ast.Call) else decorator
        )
        if not decorator_name.lower().endswith(
            ("route", ".get", ".post", ".put", ".patch", ".delete")
        ):
            item = _evidence(decorator_name, decorator, file=file)
            if item is not None:
                evidence.append(item)
        if isinstance(decorator, ast.Call):
            for argument in decorator.args:
                item = _evidence(dotted_name(argument), argument, file=file)
                if item is not None:
                    evidence.append(item)
    for child in ast.walk(node):
        if isinstance(child, ast.Call):
            name = dotted_name(child.func)
            item = _evidence(name, child, file=file)
            if item is not None:
                evidence.append(item)
            if (
                name in {"Depends", "Security"}
                or name.endswith((".Depends", ".Security"))
            ):
                for argument in child.args:
                    item = _evidence(dotted_name(argument), argument, file=file)
                    if item is not None:
                        evidence.append(item)
        elif isinstance(child, ast.Attribute):
            full_name = dotted_name(child)
            lowered = full_name.lower()
            if any(
                marker in lowered
                for marker in (
                    "is_authenticated",
                    "request.user",
                    "request.auth",
                    "session.user",
                    "current_user",
                )
            ):
                item = _evidence(full_name, child, file=file)
                if item is not None:
                    evidence.append(item)
    return tuple(
        sorted(
            {item: None for item in evidence},
            key=lambda item: (item.file, item.line, item.name, item.kind),
        )
    )


def _js_call_chain(tokens: Sequence[Token], index: int) -> bool:
    cursor = index + 1
    while cursor < len(tokens) and tokens[cursor].value in {".", "?."}:
        if (
            cursor + 1 >= len(tokens)
            or tokens[cursor + 1].kind != "identifier"
        ):
            return False
        cursor += 2
    return cursor < len(tokens) and tokens[cursor].value == "("


def _js_enclosing_opener(
    tokens: Sequence[Token], index: int
) -> int | None:
    depth = 0
    for cursor in range(index - 1, -1, -1):
        value = tokens[cursor].value
        if value in {")", "]", "}"}:
            depth += 1
        elif value in {"(", "[", "{"}:
            if depth == 0:
                return cursor
            depth -= 1
    return None


_JS_MIDDLEWARE_CALLS = frozenset(
    {
        "all",
        "delete",
        "get",
        "head",
        "options",
        "patch",
        "post",
        "put",
        "route",
        "use",
    }
)


def _js_parameter_list(tokens: Sequence[Token], opener: int) -> bool:
    if opener > 0 and tokens[opener - 1].value == "function":
        return True
    if (
        opener >= 2
        and tokens[opener - 1].kind == "identifier"
        and tokens[opener - 2].value == "function"
    ):
        return True
    close = matching_index(tokens, opener, "(", ")")
    if close is None or close + 1 >= len(tokens):
        return False
    after = tokens[close + 1].value
    if after == "=>":
        return True
    return (
        after == "{"
        and opener > 0
        and tokens[opener - 1].kind == "identifier"
    )


def _js_guard_argument(tokens: Sequence[Token], index: int) -> bool:
    if index == 0:
        return False
    previous = tokens[index - 1].value
    if previous == "@":
        return True
    if previous not in {"(", ",", "["}:
        return False
    if index + 1 >= len(tokens):
        return previous == "," or (previous == "(" and index == 1)
    following = tokens[index + 1].value
    if following not in {",", ")", "]", "=", ":"}:
        return False
    opener = _js_enclosing_opener(tokens, index)
    if opener is None:
        return previous == ","
    if tokens[opener].value == "[":
        return False
    if tokens[opener].value != "(":
        return False
    callee = tokens[opener - 1] if opener > 0 else None
    if callee is None:
        return False
    if callee.value.lower() in _JS_MIDDLEWARE_CALLS:
        return True
    if opener >= 2 and tokens[opener - 2].value == "@":
        return True
    return _js_parameter_list(tokens, opener)


def _js_in_guard_position(tokens: Sequence[Token], index: int) -> bool:
    if _js_call_chain(tokens, index):
        return True
    return _js_guard_argument(tokens, index)


def js_guards(
    tokens: Sequence[Token], *, file: str
) -> tuple[GuardEvidence, ...]:
    """Extract guard evidence from a JS/TS token stream."""
    evidence: list[GuardEvidence] = []
    for index, token in enumerate(tokens):
        if token.kind != "identifier":
            continue
        previous_value = tokens[index - 1].value if index > 0 else ""
        if (
            token.value.lower() in {"user", "session", "currentuser"}
            and index > 1
            and previous_value in {".", "?."}
            and tokens[index - 2].value.lower()
            in {"req", "request", "session", "ctx", "context"}
        ):
            evidence.append(
                GuardEvidence(
                    name=token.value,
                    kind="auth",
                    file=file,
                    line=token.line,
                    confidence=Confidence.MEDIUM,
                )
            )
            continue
        if not is_guard_name(token.value):
            continue
        if previous_value in {".", "?."}:
            continue
        if previous_value in {"const", "let", "var", "function", "class"}:
            continue
        if not _js_in_guard_position(tokens, index):
            continue
        evidence.append(
            GuardEvidence(
                name=token.value,
                kind=_guard_kind(token.value),
                file=file,
                line=token.line,
            )
        )
    deduped = {item: None for item in evidence}
    return tuple(
        sorted(
            deduped,
            key=lambda item: (item.file, item.line, item.name, item.kind),
        )
    )


def extract_auth_guards(files: FileIndex) -> tuple[GuardEvidence, ...]:
    """Extract auth and rate-limit guards from all indexed source files."""
    guards: list[GuardEvidence] = []
    for source in files.iter_text((".py",)):
        tree = parse_python(source)
        if tree is None:
            continue
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                guards.extend(python_guards(node, file=source.relative))
    for source in files.iter_text(_JS_SUFFIXES):
        guards.extend(js_guards(list(iter_tokens(source.text)), file=source.relative))
    deduped = {item: None for item in guards}
    return tuple(
        sorted(
            deduped,
            key=lambda item: (item.file, item.line, item.name, item.kind),
        )
    )


__all__ = [
    "GuardEvidence",
    "extract_auth_guards",
    "is_guard_name",
    "js_guards",
    "normalize_guard_name",
    "python_guards",
]
