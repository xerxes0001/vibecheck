"""Check 3: placeholders left where real logic should be."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from vibecheck.checks.base import (
    SourceFile,
    fix_prompt_for,
    iter_files,
    make_finding,
    parse_python,
)
from vibecheck.models import Confidence, Finding, Severity

_MARKER = re.compile(r"\b(TODO|FIXME|XXX|HACK)\b|add your code here|your code here", re.IGNORECASE)
_STUB_FUNCTION = re.compile(
    r"(raise\s+NotImplementedError|return\s+None|return\s+\{\}|return\s+\[\]|return\s+0\s*$)",
)


def _is_stub(body: list[ast.stmt]) -> bool:
    """A function whose whole body is `pass`, `...`, or a single placeholder."""
    meaningful = [node for node in body if not isinstance(node, ast.Expr) or not isinstance(node.value, ast.Constant)]
    if not meaningful:
        return True
    if len(meaningful) == 1:
        node = meaningful[0]
        if isinstance(node, ast.Pass):
            return True
        if isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call):
            name = getattr(node.exc.func, "id", "")
            return name == "NotImplementedError"
    return False


class PlaceholdersCheck:
    """Report TODO markers and functions that only pretend to work."""

    name = "placeholders"

    def run(self, root: str | Path) -> list[Finding]:
        findings: list[Finding] = []

        for source in iter_files(root, (".py", ".js", ".jsx", ".ts", ".tsx")):
            for number, line in enumerate(source.text.splitlines(), start=1):
                if not _MARKER.search(line):
                    continue
                location = f"{source.relative}:{number}"
                findings.append(
                    make_finding(
                        check=self.name,
                        rule="placeholder-marker",
                        title="A placeholder was left in the code",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        file=source.relative,
                        line=number,
                        snippet=line.strip()[:120],
                        explanation=(
                            "This line is a note to finish the work later, not the work "
                            "itself. Whatever was meant to happen here does not happen."
                        ),
                        impact=(
                            "The feature looks finished because the file exists and the code "
                            "runs, but this part does nothing."
                        ),
                        fix_prompt=fix_prompt_for(
                            location,
                            "replace the placeholder with the real logic, or remove the "
                            "function if it is not needed.",
                        ),
                    )
                )

        for source in iter_files(root, (".py",)):
            tree = parse_python(source)
            if tree is None:
                continue
            for node in ast.walk(tree):
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                if node.name.startswith("__") and node.name.endswith("__"):
                    continue
                if not _is_stub(node.body):
                    continue
                location = f"{source.relative}:{node.lineno}"
                findings.append(
                    make_finding(
                        check=self.name,
                        rule="empty-function",
                        title=f"{node.name}() does nothing",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        file=source.relative,
                        line=node.lineno,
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


placeholders_check = PlaceholdersCheck()
