"""Check 4: an error is caught and then silently ignored."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from vibecheck.checks._js_lexer import strip_comments_and_strings
from vibecheck.checks.base import (
    CheckContext,
    coerce_context,
    fix_prompt_for,
    make_finding,
    parse_python,
)
from vibecheck.graph.extractors.python import dotted_name
from vibecheck.models import Confidence, Finding, Severity
from vibecheck.rules import get_rule

_JS_EMPTY_CATCH = re.compile(
    r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}",
    re.IGNORECASE | re.DOTALL,
)
_JS_SUFFIXES = (".js", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".mjs", ".cjs")


def _handler_is_silent(handler: ast.ExceptHandler) -> bool:
    """True when the handler does nothing at all."""
    body = [node for node in handler.body if not isinstance(node, ast.Pass)]
    if not body:
        return True
    return (
        len(body) == 1
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
    )  # just a string literal, e.g. "..."


def _contextlib_suppress_aliases(tree: ast.Module) -> tuple[set[str], set[str]]:
    """Module aliases and function aliases that refer to ``contextlib.suppress``."""
    modules: set[str] = {"contextlib"}
    functions: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "contextlib":
                    modules.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module == "contextlib":
            for alias in node.names:
                if alias.name == "suppress":
                    functions.add(alias.asname or alias.name)
                elif alias.name == "*":
                    functions.add("suppress")
    return modules, functions


def _is_suppress_call(node: ast.Call, modules: set[str], functions: set[str]) -> bool:
    func = node.func
    if isinstance(func, ast.Name):
        return func.id in functions
    if isinstance(func, ast.Attribute) and func.attr == "suppress":
        return isinstance(func.value, ast.Name) and func.value.id in modules
    return False


def _is_broad_exception(node: ast.AST) -> bool:
    return dotted_name(node).rsplit(".", 1)[-1] in {"Exception", "BaseException"}


class SwallowedErrorsCheck:
    """Report places where an error is caught and dropped on the floor."""

    name = "swallowed-errors"
    version = "2"
    rule_ids = ("vibecheck.quality.swallowed-error",)

    def run(self, target: CheckContext | str | Path) -> list[Finding]:
        context = coerce_context(target)
        findings: list[Finding] = []

        for source in context.files.iter_text((".py",)):
            tree = parse_python(source)
            if tree is None:
                continue
            for node in ast.walk(tree):
                if not isinstance(node, ast.ExceptHandler):
                    continue
                if not _handler_is_silent(node):
                    continue
                findings.append(
                    self._finding(
                        source.relative,
                        node.lineno,
                        "This except block catches the error and does nothing, so the "
                        "failure disappears without a trace.",
                        "The app carries on as if the step worked. Whatever was supposed "
                        "to happen silently did not, which is very hard to debug later.",
                    )
                )

            modules, suppress_functions = _contextlib_suppress_aliases(tree)
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                if not _is_suppress_call(node, modules, suppress_functions):
                    continue
                if not any(_is_broad_exception(argument) for argument in node.args):
                    continue
                findings.append(
                    self._finding(
                        source.relative,
                        node.lineno,
                        "contextlib.suppress is given Exception or BaseException, so "
                        "every error inside the block is dropped without a trace.",
                        "The app carries on as if the step worked. Whatever was supposed "
                        "to happen silently did not, which is very hard to debug later.",
                    )
                )

        for source in context.files.iter_text(_JS_SUFFIXES):
            sanitized = strip_comments_and_strings(source.text, preserve_quotes=True)
            for match in _JS_EMPTY_CATCH.finditer(sanitized):
                line = sanitized.count("\n", 0, match.start()) + 1
                findings.append(
                    self._finding(
                        source.relative,
                        line,
                        "This catch block is empty, so the error is dropped without a word.",
                        "The failure disappears and the app carries on as if nothing "
                        "happened, which hides real bugs.",
                    )
                )
        return findings

    def _finding(
        self,
        relative: str,
        line: int,
        explanation: str,
        impact: str,
    ) -> Finding:
        location = f"{relative}:{line}"
        return make_finding(
            check=self.name,
            rule="swallowed-error",
            canonical_rule_id="vibecheck.quality.swallowed-error",
            title="An error is caught and then ignored",
            severity=Severity.FIX_SOON,
            confidence=Confidence.HIGH,
            file=relative,
            line=line,
            snippet="empty catch/except block",
            symbol=f"{relative}:{line}:empty-handler",
            explanation=explanation,
            impact=impact,
            fix_prompt=fix_prompt_for(
                location,
                "handle the error: log it, return a clear failure, or re-raise it. "
                "Do not leave the block empty.",
            ),
        )


swallowed_errors_check = SwallowedErrorsCheck()
CHECKS = (swallowed_errors_check,)
RULE_METADATA = (get_rule("vibecheck.quality.swallowed-error"),)

__all__ = [
    "CHECKS",
    "RULE_METADATA",
    "SwallowedErrorsCheck",
    "swallowed_errors_check",
]
