"""Check 3: placeholders left where real logic should be."""

from __future__ import annotations

import ast
import io
import re
import tokenize
from collections.abc import Iterator
from pathlib import Path

from vibecheck.checks._js_lexer import comment_lines
from vibecheck.checks.base import (
    CheckContext,
    coerce_context,
    fix_prompt_for,
    make_finding,
    parse_python,
)
from vibecheck.graph.extractors.python import dotted_name
from vibecheck.models import Confidence, Finding, Severity
from vibecheck.redaction import redact_text
from vibecheck.rules import get_rule

_MARKER = re.compile(
    r"\b(TODO|FIXME|XXX|HACK)\b|add your code here|your code here",
    re.IGNORECASE,
)
_JS_SUFFIXES = (".js", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".mjs", ".cjs")


def _is_stub(body: list[ast.stmt]) -> bool:
    """A function whose whole body is `pass`, `...`, or NotImplementedError."""
    meaningful = [
        node
        for node in body
        if not isinstance(node, ast.Expr) or not isinstance(node.value, ast.Constant)
    ]
    if not meaningful:
        return True
    if len(meaningful) == 1:
        node = meaningful[0]
        if isinstance(node, ast.Pass):
            return True
        if isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call):
            return dotted_name(node.exc.func) == "NotImplementedError"
    return False


def _decorator_name(decorator: ast.expr) -> str:
    target = decorator.func if isinstance(decorator, ast.Call) else decorator
    return dotted_name(target)


def _is_abstract_method(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    return any(
        _decorator_name(decorator).rsplit(".", 1)[-1] == "abstractmethod"
        for decorator in node.decorator_list
    )


def _is_click_callback(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for decorator in node.decorator_list:
        name = _decorator_name(decorator)
        if name in {"click.command", "click.group"} or name.endswith(
            (".command", ".group")
        ):
            return True
    return False


def _is_contract_class(node: ast.ClassDef) -> bool:
    return any(
        dotted_name(base).rsplit(".", 1)[-1] in {"Protocol", "TypedDict"}
        for base in node.bases
    )


def _python_comment_lines(text: str) -> Iterator[tuple[int, str]]:
    try:
        tokens = tokenize.generate_tokens(io.StringIO(text).readline)
        for token in tokens:
            if token.type == tokenize.COMMENT:
                yield token.start[0], token.string
    except (tokenize.TokenError, IndentationError):
        for number, line in enumerate(text.splitlines(), start=1):
            if "#" in line:
                yield number, line.split("#", 1)[1]


class PlaceholdersCheck:
    """Report TODO markers in comments and functions that only pretend to work."""

    name = "placeholders"
    version = "2"
    rule_ids = (
        "vibecheck.quality.placeholder",
        "vibecheck.quality.empty-function",
    )

    def run(self, target: CheckContext | str | Path) -> list[Finding]:
        context = coerce_context(target)
        findings: list[Finding] = []

        for source in context.files.iter_text((".py",)):
            seen_lines: set[int] = set()
            for number, comment in _python_comment_lines(source.text):
                if number in seen_lines or not _MARKER.search(comment):
                    continue
                seen_lines.add(number)
                findings.append(self._marker(source.relative, number, source.text))

        for source in context.files.iter_text(_JS_SUFFIXES):
            seen_lines = set()
            for number, comment in comment_lines(source.text):
                if number in seen_lines or not _MARKER.search(comment):
                    continue
                seen_lines.add(number)
                findings.append(self._marker(source.relative, number, source.text))

        for source in context.files.iter_text((".py",)):
            tree = parse_python(source)
            if tree is None:
                continue
            contract_methods = {
                id(child)
                for node in ast.walk(tree)
                if isinstance(node, ast.ClassDef) and _is_contract_class(node)
                for child in node.body
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
            }
            for node in ast.walk(tree):
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                if node.name.startswith("__") and node.name.endswith("__"):
                    continue
                if id(node) in contract_methods:
                    continue
                if _is_abstract_method(node) or _is_click_callback(node):
                    continue
                if not _is_stub(node.body):
                    continue
                location = f"{source.relative}:{node.lineno}"
                findings.append(
                    make_finding(
                        check=self.name,
                        rule="empty-function",
                        canonical_rule_id="vibecheck.quality.empty-function",
                        title=f"{node.name}() does nothing",
                        severity=Severity.FIX_SOON,
                        confidence=Confidence.MEDIUM,
                        file=source.relative,
                        line=node.lineno,
                        snippet=f"def {node.name}(...): <empty body>",
                        symbol=f"{source.relative}:{node.name}",
                        explanation=(
                            f"{node.name}() is defined but its body only passes or raises "
                            "NotImplementedError, so calling it does nothing."
                        ),
                        impact=(
                            "Everything that calls it silently gets nothing back. That is "
                            "usually discovered much later, in production."
                        ),
                        fix_prompt=fix_prompt_for(
                            location,
                            f"implement {node.name}() properly, or delete it and its callers.",
                        ),
                    )
                )
        return findings

    def _marker(self, relative: str, line: int, text: str) -> Finding:
        lines = text.splitlines()
        snippet = (
            redact_text(lines[line - 1].strip()[:160])
            if 0 < line <= len(lines)
            else ""
        )
        location = f"{relative}:{line}"
        return make_finding(
            check=self.name,
            rule="placeholder-marker",
            canonical_rule_id="vibecheck.quality.placeholder",
            title="A placeholder was left in the code",
            severity=Severity.FIX_SOON,
            confidence=Confidence.HIGH,
            file=relative,
            line=line,
            snippet=snippet,
            symbol=f"{relative}:{line}:marker",
            explanation=(
                "This comment is a note to finish the work later, not the work itself. "
                "Whatever was meant to happen here does not happen."
            ),
            impact=(
                "The feature looks finished because the file exists and the code runs, but "
                "this part does nothing."
            ),
            fix_prompt=fix_prompt_for(
                location,
                "replace the placeholder with the real logic, or remove the function if "
                "it is not needed.",
            ),
        )


placeholders_check = PlaceholdersCheck()
CHECKS = (placeholders_check,)
RULE_METADATA = (
    get_rule("vibecheck.quality.placeholder"),
    get_rule("vibecheck.quality.empty-function"),
)

__all__ = [
    "CHECKS",
    "RULE_METADATA",
    "PlaceholdersCheck",
    "placeholders_check",
]
