"""Ruff runner: maps ``ruff check --output-format json`` diagnostics to findings."""

from __future__ import annotations

import json
from pathlib import Path

from vibecheck.masking import mask_quoted_secrets
from vibecheck.models import Confidence, Finding, Severity
from vibecheck.runners.base import ToolResult, relative_path, run_tool

# Explicit severities for well-known rules; everything else falls back to a
# prefix-based heuristic in _severity_for_rule.
_RULE_SEVERITY: dict[str, Severity] = {
    "E722": Severity.MEDIUM,
    "E999": Severity.HIGH,
    "F821": Severity.HIGH,
    "F822": Severity.HIGH,
    "F823": Severity.HIGH,
    "F811": Severity.MEDIUM,
    "F401": Severity.LOW,
    "F841": Severity.LOW,
    "S101": Severity.LOW,
    "S105": Severity.HIGH,
    "S106": Severity.HIGH,
    "S107": Severity.HIGH,
    "S608": Severity.HIGH,
}

# (plain explanation, what could happen) for rules we can explain plainly.
_RULE_INFO: dict[str, tuple[str, str]] = {
    "E722": (
        (
            "A bare `except:` catches every exception, including KeyboardInterrupt and "
            "SystemExit, and silently hides real errors."
        ),
        "Bugs and failures can be swallowed silently, making problems hard to diagnose.",
    ),
    "E999": (
        "The file has a syntax error and cannot be parsed reliably.",
        "The module may fail to import or run at all.",
    ),
    "F401": (
        "An imported name is never used.",
        "Unused imports add noise and can mask leftover or unintended dependencies.",
    ),
    "F841": (
        "A local variable is assigned a value but never used.",
        "Dead assignments often signal a logic mistake or forgotten code path.",
    ),
    "F821": (
        "A name is used before it is defined.",
        "Code using this name will raise NameError at runtime.",
    ),
    "F811": (
        "A name is redefined without being used in between.",
        "The earlier definition is silently shadowed, which can hide bugs.",
    ),
    "S101": (
        "An `assert` statement is used in application code.",
        (
            "Asserts are stripped when Python runs with optimisation and should not enforce "
            "security or validation checks."
        ),
    ),
    "S105": (
        "A hardcoded password or secret string was found in source code.",
        "Anyone with access to the code can read the secret and impersonate the app or user.",
    ),
    "S106": (
        "A hardcoded password or secret was passed as a function argument.",
        "Secrets in source code leak through version control and logs.",
    ),
    "S107": (
        "A hardcoded password or secret was assigned to a default argument.",
        "Secrets in source code leak through version control and logs.",
    ),
    "S608": (
        "SQL is built with string formatting or an f-string instead of query parameters.",
        "Untrusted input can change the query and expose or destroy data (SQL injection).",
    ),
}


def _severity_for_rule(code: str, raw_severity: object = None) -> Severity:
    """Derive a VibeCheck severity from a Ruff rule code."""
    normalized = (code or "").upper()
    if normalized in _RULE_SEVERITY:
        return _RULE_SEVERITY[normalized]
    if normalized.startswith("S"):
        return Severity.HIGH
    if normalized.startswith(("E9", "F82")):
        return Severity.HIGH
    if normalized.startswith("F"):
        return Severity.MEDIUM
    if normalized.startswith("B"):
        return Severity.MEDIUM
    if normalized.startswith(("E", "W", "I", "UP", "C4", "SIM", "RUF")):
        return Severity.LOW
    # Fall back to Ruff's own diagnostic level when the code is unfamiliar.
    if str(raw_severity or "").lower() == "error":
        return Severity.MEDIUM
    return Severity.LOW


def _explain_rule(code: str, message: str) -> tuple[str, str]:
    if code in _RULE_INFO:
        return _RULE_INFO[code]
    explanation = f"Ruff rule {code} flagged this line: {message}"
    return explanation, "If left unfixed, this can lead to bugs or security weaknesses."


def _parse_ruff_output(root: str | Path, stdout: str) -> list[Finding]:
    diagnostics = json.loads(stdout or "[]")
    if not isinstance(diagnostics, list):
        raise TypeError("unexpected ruff JSON output")

    findings: list[Finding] = []
    for diagnostic in diagnostics:
        if not isinstance(diagnostic, dict):
            continue
        code = str(diagnostic.get("code") or "ruff")
        message = mask_quoted_secrets(
            str(diagnostic.get("message") or f"Ruff rule {code}")
        )
        location = diagnostic.get("location") or {}
        line = location.get("row") if isinstance(location, dict) else None
        line_number = line if isinstance(line, int) else None
        filename = relative_path(diagnostic.get("filename"), root)
        explanation, impact = _explain_rule(code, message)
        if filename and line_number is not None:
            location_text = f"{filename}:{line_number}"
        else:
            location_text = filename or "unknown location"

        findings.append(
            Finding(
                id=f"ruff:{code}:{filename or 'unknown'}:{line_number or 0}",
                tool="ruff",
                rule=code,
                title=message,
                severity=_severity_for_rule(code, diagnostic.get("severity")),
                confidence=Confidence.HIGH,
                file=filename,
                line=line_number,
                snippet="",
                plain_explanation=explanation,
                what_could_happen=impact,
                fix_prompt=f"Fix Ruff rule {code} at {location_text}: {message}",
            )
        )
    return findings


class RuffRunner:
    """Run Ruff's linter and convert its JSON diagnostics into findings."""

    name = "ruff"

    def __init__(self, binary: str = "ruff", timeout: float = 60.0) -> None:
        self.binary = binary
        self.timeout = timeout

    def run_with_status(self, root: str | Path) -> ToolResult:
        command = [
            self.binary,
            "check",
            "--output-format",
            "json",
            "--no-cache",
            str(root),
        ]
        return run_tool(
            command,
            lambda stdout: _parse_ruff_output(root, stdout),
            timeout=self.timeout,
        )

    def run(self, root: str | Path) -> list[Finding]:
        return self.run_with_status(root).findings


ruff_runner = RuffRunner()
