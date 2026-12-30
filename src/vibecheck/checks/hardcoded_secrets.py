"""Check 5: a password, key or token written straight into the code."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from vibecheck.checks.base import (
    CheckContext,
    coerce_context,
    fix_prompt_for,
    make_finding,
    parse_python,
)
from vibecheck.graph.extractors.js_lexer import iter_tokens
from vibecheck.masking import mask_secret
from vibecheck.models import Confidence, Finding, Severity
from vibecheck.redaction import redact_text
from vibecheck.rules import get_rule

_SECRET_NAME = re.compile(
    r"(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|"
    r"private[_-]?key|credential)",
    re.IGNORECASE,
)
_NON_SECRET_SUFFIX = re.compile(
    r"(?:HEADER|HEADER_NAME|LENGTH|MIN_LENGTH|MAX_LENGTH|TTL|ALGORITHM|ALGO|"
    r"FORMAT|PREFIX|PATTERN|ENV)$",
    re.IGNORECASE,
)
_QUERY_SECRET = re.compile(
    r"[?&](?:token|key|api[_-]?key|secret|password|auth|access[_-]?token)=",
    re.IGNORECASE,
)
_PLACEHOLDERS = {
    "your_password_here",
    "changeme",
    "password",
    "secret",
    "todo",
    "xxxxxxxx",
    "your-api-key",
    "your_api_key",
}
_JS_SUFFIXES = (".js", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".mjs", ".cjs")


def _is_placeholder(value: str) -> bool:
    stripped = value.strip()
    lowered = stripped.lower()
    if len(stripped) < 8:
        return True
    return lowered in _PLACEHOLDERS or lowered.startswith(("your_", "your-", "<"))


def _is_secret_name(name: str) -> bool:
    if _NON_SECRET_SUFFIX.search(name):
        return False
    return bool(_SECRET_NAME.search(name))


def _target_secret_name(target: ast.AST) -> str | None:
    candidate = ""
    if isinstance(target, ast.Name):
        candidate = target.id
    elif isinstance(target, ast.Attribute):
        candidate = target.attr
    elif isinstance(target, ast.Subscript):
        if isinstance(target.slice, ast.Constant) and isinstance(
            target.slice.value, str
        ):
            candidate = target.slice.value
        elif isinstance(target.value, ast.Name):
            candidate = target.value.id
    return candidate if candidate and _is_secret_name(candidate) else None


def _reads_environment(node: ast.AST) -> bool:
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and child.id in {"environ", "getenv"}:
            return True
        if isinstance(child, ast.Attribute) and child.attr in {"environ", "getenv"}:
            return True
    return False


def _literal_values(node: ast.AST) -> list[tuple[str, str]]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [("value", node.value)]
    if isinstance(node, ast.Dict):
        values: list[tuple[str, str]] = []
        for key, value in zip(node.keys, node.values, strict=True):
            if (
                isinstance(key, ast.Constant)
                and isinstance(key.value, str)
                and isinstance(value, ast.Constant)
                and isinstance(value.value, str)
            ):
                values.append((key.value, value.value))
        return values
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return [
            ("value", child.value)
            for child in node.elts
            if isinstance(child, ast.Constant) and isinstance(child.value, str)
        ]
    return []


def _python_secret_entries(tree: ast.Module) -> list[tuple[int, str, str]]:
    entries: list[tuple[int, str, str]] = []
    seen: set[tuple[int, str]] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            value = node.value
            if value is None or _reads_environment(value):
                continue
            target_secret = next(
                (
                    candidate
                    for candidate in (
                        _target_secret_name(target) for target in targets
                    )
                    if candidate is not None
                ),
                None,
            )
            for key, literal in _literal_values(value):
                key_is_secret = _is_secret_name(key)
                if target_secret is None and not key_is_secret:
                    continue
                if _is_placeholder(literal):
                    continue
                name = target_secret or key
                if literal.strip().lower() == name.strip().lower():
                    continue
                identity = (node.lineno, name)
                if identity not in seen:
                    seen.add(identity)
                    entries.append((node.lineno, name, literal))
            for child in ast.walk(value):
                if not isinstance(child, ast.Constant) or not isinstance(child.value, str):
                    continue
                if _QUERY_SECRET.search(child.value):
                    identity = (child.lineno, "url-query")
                    if identity not in seen:
                        seen.add(identity)
                        entries.append((child.lineno, "url query secret", child.value))
    return entries


def _javascript_secret_entries(text: str) -> list[tuple[int, str, str]]:
    tokens = list(iter_tokens(text))
    entries: list[tuple[int, str, str]] = []
    seen: set[tuple[int, str, str]] = set()

    def add(line: int, name: str, value: str) -> None:
        if _is_placeholder(value):
            return
        key = (line, name, value[:16])
        if key not in seen:
            seen.add(key)
            entries.append((line, name, value))

    for index, token in enumerate(tokens):
        if token.kind != "string":
            continue
        if _QUERY_SECRET.search(token.value):
            add(token.line, "url query secret", token.value)
        if index < 2 or tokens[index - 1].value not in {"=", ":"}:
            continue
        name_token = tokens[index - 2]
        if name_token.kind not in {"identifier", "string"}:
            continue
        if not _is_secret_name(name_token.value):
            continue
        add(token.line, name_token.value, token.value)
    return entries


class HardcodedSecretsCheck:
    """Report credential-looking assignments whose value is a literal."""

    name = "hardcoded-secrets"
    version = "2"
    rule_ids = ("vibecheck.secrets.hardcoded",)

    def run(self, target: CheckContext | str | Path) -> list[Finding]:
        context = coerce_context(target)
        findings: list[Finding] = []
        for source in context.files.iter_text((".py",)):
            tree = parse_python(source)
            if tree is None:
                continue
            for line, name, value in _python_secret_entries(tree):
                findings.append(self._finding(source.relative, line, name, value))
        for source in context.files.iter_text(_JS_SUFFIXES):
            for line, name, value in _javascript_secret_entries(source.text):
                findings.append(self._finding(source.relative, line, name, value))
        return findings

    def _finding(
        self, relative: str, line: int, name: str, value: str
    ) -> Finding:
        location = f"{relative}:{line}"
        masked = mask_secret(value)
        snippet = (
            redact_text(f"{name} = {value}")
            if name == "url query secret"
            else f"{name} = {masked}"
        )
        return make_finding(
            check=self.name,
            rule="hardcoded-secret",
            canonical_rule_id="vibecheck.secrets.hardcoded",
            title=f"A {name} is written into the code",
            severity=Severity.FIX_NOW,
            confidence=Confidence.HIGH,
            file=relative,
            line=line,
            snippet=snippet,
            symbol=name,
            explanation=(
                f"{name} is set to a literal value ({masked}). The value is shown only in part."
            ),
            impact=(
                "Anyone who can read this file, or its history in git, can use that "
                "credential. Deleting it later does not revoke it."
            ),
            fix_prompt=fix_prompt_for(
                location,
                "read the value from an environment variable instead, and rotate the "
                "credential in the provider's dashboard.",
            ),
        )


hardcoded_secrets_check = HardcodedSecretsCheck()
CHECKS = (hardcoded_secrets_check,)
RULE_METADATA = (get_rule("vibecheck.secrets.hardcoded"),)

__all__ = [
    "CHECKS",
    "RULE_METADATA",
    "HardcodedSecretsCheck",
    "hardcoded_secrets_check",
]
