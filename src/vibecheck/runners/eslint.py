"""ESLint runner for JavaScript and TypeScript.

ESLint runs with the configuration bundled in this package, so a scan needs no
plugins, no install step and no network.
"""

from __future__ import annotations

import json
from pathlib import Path

from vibecheck.models import Confidence, Finding, Severity
from vibecheck.runners.base import ToolResult, relative_path, run_tool

BUNDLED_CONFIG = Path(__file__).resolve().parent.parent / "rules" / "eslint.config.mjs"

JS_EXTENSIONS = frozenset({".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"})
_SKIP_DIRS = frozenset({"node_modules", ".git", "dist", "build", "coverage"})


def _has_javascript(root: Path) -> bool:
    """True when the tree contains at least one file ESLint would look at."""
    for path in root.rglob("*"):
        if path.suffix.lower() not in JS_EXTENSIONS or not path.is_file():
            continue
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        return True
    return False

# Rules that usually mean the code is wrong, not just untidy.
_HIGH_RULES = frozenset(
    {
        "no-eval",
        "no-implied-eval",
        "no-new-func",
        "no-undef",
        "no-dupe-keys",
        "no-dupe-args",
        "no-unreachable",
        "no-func-assign",
        "no-cond-assign",
        "use-isnan",
        "valid-typeof",
        "no-async-promise-executor",
    }
)

_RULE_INFO: dict[str, tuple[str, str]] = {
    "no-eval": (
        "eval() runs whatever text it is given as code.",
        "Anyone who can influence that text can run their own code in this app.",
    ),
    "no-implied-eval": (
        "setTimeout and setInterval are given a string, which is run as code.",
        "Text that reaches it becomes code, so a user can run their own.",
    ),
    "no-new-func": (
        "The Function constructor builds a function out of text and runs it.",
        "Text that reaches it becomes code, so a user can run their own.",
    ),
    "no-undef": (
        "A name is used that is never defined or imported.",
        "This throws ReferenceError as soon as that line runs.",
    ),
    "no-unused-vars": (
        "A variable is declared and never used.",
        "Usually a leftover or a forgotten code path, and it hides the real intent.",
    ),
    "no-empty": (
        "A block is empty, so the error or condition it catches is silently ignored.",
        "Failures disappear without a trace, which makes real bugs very hard to find.",
    ),
    "eqeqeq": (
        "Two values are compared with == or !=, which converts types first.",
        "'1' == 1 is true and 0 == '' is true, so a check can pass when it should not.",
    ),
    "no-dupe-keys": (
        "The same key is written twice in one object.",
        "The later value silently replaces the earlier one.",
    ),
    "no-unreachable": (
        "This code can never run because the function has already returned.",
        "The work was meant to happen and silently does not.",
    ),
    "no-cond-assign": (
        "An assignment is used where a comparison was probably meant.",
        "The condition is the assigned value, so the branch goes the wrong way.",
    ),
}


def _parse_eslint_output(root: str | Path, stdout: str) -> list[Finding]:
    if not (stdout or "").strip():
        raise ValueError("eslint produced no output")
    report = json.loads(stdout)
    if not isinstance(report, list):
        raise TypeError("unexpected eslint JSON output")

    findings: list[Finding] = []
    for entry in report:
        if not isinstance(entry, dict):
            continue
        filename = relative_path(entry.get("filePath"), root)
        for message in entry.get("messages") or []:
            if not isinstance(message, dict):
                continue
            rule = str(message.get("ruleId") or "parse-error")
            line = message.get("line")
            line_number = line if isinstance(line, int) else None
            text = str(message.get("message") or rule).strip()
            location = f"{filename}:{line_number}" if filename and line_number else (filename or "unknown")

            if rule in _HIGH_RULES:
                severity = Severity.HIGH
            elif int(message.get("severity") or 1) == 2:
                severity = Severity.MEDIUM
            else:
                severity = Severity.LOW

            explanation, impact = _RULE_INFO.get(
                rule,
                (
                    f"ESLint rule {rule} flagged this line: {text}",
                    "Left as it is, this can cause wrong behaviour at runtime.",
                ),
            )

            findings.append(
                Finding(
                    id=f"eslint:{rule}:{filename or 'unknown'}:{line_number or 0}",
                    tool="eslint",
                    rule=rule,
                    title=text,
                    severity=severity,
                    confidence=Confidence.HIGH,
                    file=filename,
                    line=line_number,
                    snippet="",
                    plain_explanation=explanation,
                    what_could_happen=impact,
                    fix_prompt=(
                        f"In {location}, fix ESLint rule {rule}: {text} Fix only this "
                        "issue, do not change other behaviour, then tell me in simple "
                        "words what you changed and how I can test it."
                    ),
                )
            )
    return findings


class EslintRunner:
    """Run ESLint with the bundled configuration."""

    name = "eslint"

    def __init__(
        self,
        binary: str = "eslint",
        config: str | Path = BUNDLED_CONFIG,
        timeout: float = 180.0,
    ) -> None:
        self.binary = binary
        self.config = config
        self.timeout = timeout

    def run_with_status(self, root: str | Path) -> ToolResult:
        if not Path(self.config).is_file():
            return ToolResult(status="failed", stderr="bundled eslint config is missing")

        if not _has_javascript(Path(root)):
            # ESLint errors out when there is nothing to lint, which is not a
            # failure: this project simply has no JavaScript or TypeScript.
            return ToolResult(status="skipped", stderr="no JavaScript or TypeScript files")

        command = [
            self.binary,
            "--config",
            str(self.config),
            "--format",
            "json",
            "--no-warn-ignored",
            str(root),
        ]
        return run_tool(
            command,
            lambda stdout: _parse_eslint_output(root, stdout),
            timeout=self.timeout,
        )

    def run(self, root: str | Path) -> list[Finding]:
        return self.run_with_status(root).findings


eslint_runner = EslintRunner()
