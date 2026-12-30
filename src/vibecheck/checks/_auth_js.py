"""JavaScript and JSON helpers for auth/session detection."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from pathlib import Path

from vibecheck.checks._auth_python import (
    _BACKEND_DIRS,
    _FRONTEND_DIRS,
    _LOCALHOST_URL,
    _SENSITIVE_AUTH_VARIABLE,
    _masked_source_line,
)
from vibecheck.checks._js_lexer import Token as _Token
from vibecheck.checks._js_lexer import iter_tokens as _iter_tokens
from vibecheck.graph.extractors.js_lexer import js_property_value, matching_index
from vibecheck.models import Finding
from vibecheck.redaction import redact_text


def _is_frontend_file(relative: str, text: str, path_hint: str = "") -> bool:
    candidates = [relative, path_hint] if path_hint else [relative]
    for candidate in candidates:
        normalized = candidate.replace("\\", "/").lower()
        parts = [part for part in normalized.split("/") if part]
        if not any(part in _BACKEND_DIRS for part in parts):
            if re.search(r"""^\s*["']use client["']""", text[:4096], re.MULTILINE):
                return True
            suffix = Path(normalized).suffix
            if suffix in {".jsx", ".tsx", ".vue", ".svelte"}:
                return True
            if any(part in _FRONTEND_DIRS for part in parts):
                return True
    return False


def _js_cookie_properties(tokens: Sequence[_Token]) -> dict[str, str]:
    values: dict[str, str] = {}
    for index in range(len(tokens) - 2):
        key, value_token = js_property_value(tokens, index)
        if key is None or value_token is None:
            continue
        if key in {"httponly", "secure", "samesite"}:
            values[key] = value_token.value.lower()
    return values


def scan_javascript(check: object, relative: str, text: str, path_hint: str = "") -> list[Finding]:
    tokens = list(_iter_tokens(text))
    lines = text.splitlines()
    findings: list[Finding] = []

    for index, token in enumerate(tokens):
        if token.kind != "string":
            continue
        if (
            index >= 2
            and tokens[index - 1].value in {"==", "===", "!=", "!=="}
            and tokens[index - 2].kind == "identifier"
            and _SENSITIVE_AUTH_VARIABLE.search(tokens[index - 2].value)
        ):
            findings.append(
                check._mock_bypass(
                    relative,
                    token.line,
                    _masked_source_line(lines, token.line, (token.value,)),
                    f"{relative}:{token.line}:{tokens[index - 2].value}",
                )
            )
        if _LOCALHOST_URL.search(token.value) and _is_frontend_file(
            relative, text, path_hint
        ):
            findings.append(check._localhost(relative, token.line, token.value))

    for index in range(len(tokens) - 3):
        key, value_token = js_property_value(tokens, index)
        if (
            key in {"verify_signature", "verifysignature"}
            and value_token
            and value_token.value.lower() == "false"
        ):
                findings.append(
                    check._jwt_disabled(
                        relative,
                        tokens[index].line,
                        redact_text(lines[tokens[index].line - 1].strip()),
                    )
                )
        if (
            key in {"alg", "algorithm"}
            and value_token
            and value_token.kind == "string"
            and value_token.value.lower() == "none"
        ):
                findings.append(
                    check._jwt_disabled(
                        relative,
                        tokens[index].line,
                        redact_text(lines[tokens[index].line - 1].strip()),
                    )
                )
        if (
            key == "role"
            and value_token
            and value_token.kind == "string"
            and value_token.value.lower() in {"admin", "root", "owner"}
        ):
            window = tokens[max(0, index - 12) : index]
            has_fallback = any(
                candidate.value in {"||", "??"} for candidate in window
            )
            direct_user = False
            for cursor in range(max(1, index - 8), index):
                if tokens[cursor].value != "=":
                    continue
                target = tokens[cursor - 1]
                if (
                    target.kind == "identifier"
                    and target.value.lower()
                    in {"user", "currentuser", "authuser", "adminuser"}
                    and "[" not in {
                        item.value for item in tokens[cursor + 1 : index]
                    }
                ):
                    direct_user = True
                    break
            if has_fallback or direct_user:
                findings.append(
                    check._mock_bypass(
                        relative,
                        tokens[index].line,
                        redact_text(lines[tokens[index].line - 1].strip()),
                        f"{relative}:{tokens[index].line}:admin-fallback",
                    )
                )

    for index, token in enumerate(tokens):
        if token.kind != "identifier" or token.value.lower() not in {
            "cookie",
            "session",
        }:
            continue
        if index > 0 and tokens[index - 1].value == "." and token.value.lower() == "session":
            continue
        open_index = next(
            (
                cursor
                for cursor in range(index + 1, min(len(tokens), index + 4))
                if tokens[cursor].value == "("
            ),
            None,
        )
        if open_index is None:
            continue
        close_index = matching_index(tokens, open_index, "(", ")")
        if close_index is None:
            continue
        arguments = tokens[open_index + 1 : close_index]
        properties = _js_cookie_properties(arguments)
        reasons: list[str] = []
        if properties.get("httponly") == "false":
            reasons.append("HttpOnly is disabled")
        if properties.get("secure") == "false":
            reasons.append("Secure is disabled")
        if properties.get("samesite") == "none" and properties.get("secure") != "true":
            reasons.append("SameSite=None is used without Secure")
        if not reasons:
            continue
        cookie_name = next(
            (item.value for item in arguments if item.kind == "string"),
            None,
        )
        findings.append(
            check._insecure_cookie(
                relative,
                token.line,
                redact_text(lines[token.line - 1].strip()),
                cookie_name,
                reasons,
            )
        )
    return findings



def scan_json(check: object, relative: str, text: str) -> list[Finding]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    findings: list[Finding] = []
    lines = text.splitlines()
    line_queues: dict[str, list[int]] = {}
    for number, line in enumerate(lines, start=1):
        for match in re.finditer(r'"([^"]+)"\s*:', line):
            line_queues.setdefault(match.group(1).lower(), []).append(number)

    def next_line(key: str) -> int:
        queue = line_queues.get(key, [])
        return queue.pop(0) if queue else 1

    def walk(
        value: object,
        in_cookie: bool = False,
        path: tuple[str, ...] = (),
    ) -> None:
        if isinstance(value, dict):
            cookie_context = in_cookie or "cookie" in {
                str(key).lower() for key in value
            }
            for raw_key, child in value.items():
                key = str(raw_key)
                lowered = key.lower()
                line = next_line(lowered)
                if lowered in {"verify_signature", "verifysignature"} and child is False:
                    findings.append(
                        check._jwt_disabled(
                            relative,
                            line,
                            redact_text(lines[line - 1].strip()),
                        )
                    )
                if (
                    lowered in {"alg", "algorithm"}
                    and isinstance(child, str)
                    and child.lower() == "none"
                ):
                    findings.append(
                        check._jwt_disabled(
                            relative,
                            line,
                            redact_text(lines[line - 1].strip()),
                        )
                    )
                if cookie_context:
                    reasons: list[str] = []
                    if lowered == "httponly" and child is False:
                        reasons.append("HttpOnly is disabled")
                    if lowered == "secure" and child is False:
                        reasons.append("Secure is disabled")
                    if (
                        lowered == "samesite"
                        and isinstance(child, str)
                        and child.lower() == "none"
                        and value.get("secure", False) is not True
                    ):
                        reasons.append("SameSite=None is used without Secure")
                    if reasons:
                        findings.append(
                            check._insecure_cookie(
                                relative,
                                line,
                                redact_text(lines[line - 1].strip()),
                                None,
                                reasons,
                                identity="json:" + ".".join((*path, key)),
                            )
                        )
                walk(child, cookie_context, (*path, key))
        elif isinstance(value, list):
            for child in value:
                walk(child, in_cookie, path)

    walk(data)
    return findings

