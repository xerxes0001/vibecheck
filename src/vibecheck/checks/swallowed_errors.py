"""Check 4: an error is caught and then silently ignored."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from vibecheck.checks.base import (
    fix_prompt_for,
    iter_files,
    make_finding,
    parse_python,
)
from vibecheck.models import Confidence, Finding, Severity

# catch (e) { }  or  catch { }  in JavaScript, with nothing inside.
_JS_EMPTY_CATCH = re.compile(r"catch\s*(\([^)]*\))?\s*\{\s*\}", re.IGNORECASE)


def _handler_is_silent(handler: ast.ExceptHandler) -> bool:
    """True when the handler does nothing at all."""
    body = [node for node in handler.body if not isinstance(node, ast.Pass)]
    if not body:
        return True
    if len(body) == 1 and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
        return True  # just a string literal, e.g. "..."
    return False


class SwallowedErrorsCheck:
    """Report places where an error is caught and dropped on the floor."""

    name = "swallowed-errors"

    def run(self, root: str | Path) -> list[Finding]:
        findings: list[Finding] = []

        for source in iter_files(root, (".py",)):
            tree = parse_python(source)
            if tree is None:
                continue
            for node in ast.walk(tree):
                if not isinstance(node, ast.ExceptHandler):
                    continue
                if not _handler_is_silent(node):
                    continue
                location = f"{source.relative}:{node.lineno}"
                caught = node.type is None and "everything" or "this error"
                findings.append(
                    make_finding(
                        check=self.name,
                        rule="swallowed-error",
                        title="An error is caught and then ignored",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        file=source.relative,
                        line=node.lineno,
                        explanation=(
                            "This except block catches the error and does nothing, so the "
                            "failure disappears without a trace."
                        ),
                        impact=(
                            "The app carries on as if the step worked. Whatever was supposed "
                            "to happen silently did not, which is very hard to debug later."
                        ),
                        fix_prompt=fix_prompt_for(
                            location,
                            "handle the error: log it, return a clear failure, or re-raise it. "
                            "Do not leave the block empty.",
                        ),
                    )
                )

        for source in iter_files(root, (".js", ".jsx", ".ts", ".tsx")):
            for number, line in enumerate(source.text.splitlines(), start=1):
                if not _JS_EMPTY_CATCH.search(line):
                    continue
                location = f"{source.relative}:{number}"
                findings.append(
                    make_finding(
                        check=self.name,
                        rule="swallowed-error",
                        title="An error is caught and then ignored",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        file=source.relative,
                        line=number,
                        snippet=line.strip()[:120],
                        explanation=(
                            "This catch block is empty, so the error is dropped without a word."
                        ),
                        impact=(
                            "The failure disappears and the app carries on as if nothing "
                            "happened, which hides real bugs."
                        ),
                        fix_prompt=fix_prompt_for(
                            location,
                            "handle the error: log it or show the user a clear message. Do "
                            "not leave the catch block empty.",
                        ),
                    )
                )
        return findings


swallowed_errors_check = SwallowedErrorsCheck()
