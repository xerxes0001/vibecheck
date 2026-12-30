"""Shared hosting/deploy helpers and constants."""

from __future__ import annotations

import re
from collections.abc import Sequence

from vibecheck.checks._js_lexer import Token
from vibecheck.models import Finding

_SECRET_NAME = re.compile(
    r"(?:^|[_-])(?:SECRET|SECRETS|PASSWORD|PASSWD|PWD|TOKEN|CREDENTIAL|CREDENTIALS)(?:$|[_-])"
    r"|(?:^|[_-])(?:API|ACCESS|PRIVATE|SIGNING|ENCRYPTION|SECRET)[_-]?KEY(?:$|[_-])"
    r"|(?:^|[_-])(?:DATABASE|DB)_URL(?:$|[_-])",
    re.IGNORECASE,
)
_REQUEST_SOURCE = (
    "request.args",
    "request.form",
    "request.json",
    "request.values",
    "request.files",
    "request.GET",
    "request.POST",
    "request.data",
    "request.query_params",
    "request.body",
    "req.query",
    "req.body",
    "req.params",
)
_SQL_KEYWORD = re.compile(
    r"\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE)\b",
    re.IGNORECASE,
)
_JS_REQUEST_INTERPOLATION = re.compile(
    r"\$\{\s*(?:req|request)\.(?:body|query|params|headers)\b",
    re.IGNORECASE,
)
_JS_SUFFIXES = frozenset({".js", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".mjs", ".cjs"})

def _line_text(lines: Sequence[str], line: int) -> str:
    return lines[line - 1].strip() if 0 < line <= len(lines) else ""


def _tokens_reference_request(tokens: Sequence[Token]) -> bool:
    for index in range(len(tokens) - 2):
        if (
            tokens[index].kind == "identifier"
            and tokens[index].value in {"req", "request"}
            and tokens[index + 1].value == "."
            and tokens[index + 2].kind == "identifier"
            and tokens[index + 2].value
            in {"body", "query", "params", "headers", "form", "json"}
        ):
            return True
    return False


def _deduplicate(findings: Sequence[Finding]) -> list[Finding]:
    seen: set[tuple[str | None, int | None, str]] = set()
    result: list[Finding] = []
    for finding in findings:
        key = (finding.file, finding.line, finding.canonical_rule_id)
        if key in seen:
            continue
        seen.add(key)
        result.append(finding)
    return result
