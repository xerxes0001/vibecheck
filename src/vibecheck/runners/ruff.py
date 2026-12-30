"""Ruff runner: maps ``ruff check --output-format json`` diagnostics to findings."""

from __future__ import annotations

import json
from pathlib import Path

from vibecheck.masking import mask_quoted_secrets
from vibecheck.models import (
    Confidence,
    Finding,
    FindingCategory,
    ScannerState,
    Severity,
)
from vibecheck.rules import canonical_rule_id_for, category_for_rule_id
from vibecheck.runners.base import (
    RunnerContext,
    ToolResult,
    allowed_paths_for,
    context_for_root,
    missing_binary_result,
    require_relative_path,
    run_tool,
    scanner_targets,
)

_RULE_SEVERITY: dict[str, Severity] = {
    "E722": Severity.FIX_SOON,
    "E999": Severity.FIX_NOW,
    "F821": Severity.FIX_NOW,
    "F822": Severity.FIX_NOW,
    "F823": Severity.FIX_NOW,
    "F811": Severity.FIX_SOON,
    "F401": Severity.MINOR,
    "F841": Severity.MINOR,
    "S101": Severity.MINOR,
    "S105": Severity.FIX_NOW,
    "S106": Severity.FIX_NOW,
    "S107": Severity.FIX_NOW,
    "S110": Severity.FIX_SOON,
    "S608": Severity.FIX_NOW,
}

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
    "S110": (
        "An exception is caught and ignored instead of being handled or reported.",
        "Bugs and failures can be swallowed silently, making problems hard to diagnose.",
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
        return Severity.FIX_NOW
    if normalized.startswith(("E9", "F82")):
        return Severity.FIX_NOW
    if normalized.startswith("F"):
        return Severity.FIX_SOON
    if normalized.startswith("B"):
        return Severity.FIX_SOON
    if normalized.startswith(("E", "W", "I", "UP", "C4", "SIM", "RUF")):
        return Severity.MINOR
    if str(raw_severity or "").lower() == "error":
        return Severity.FIX_SOON
    return Severity.MINOR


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
        message = mask_quoted_secrets(str(diagnostic.get("message") or f"Ruff rule {code}"))
        location = diagnostic.get("location") or {}
        line = location.get("row") if isinstance(location, dict) else None
        line_number = line if isinstance(line, int) else None
        filename = require_relative_path(diagnostic.get("filename"), root)
        explanation, impact = _explain_rule(code, message)
        if filename and line_number is not None:
            location_text = f"{filename}:{line_number}"
        else:
            location_text = filename or "unknown location"
        canonical = canonical_rule_id_for("ruff", code)
        category = (
            category_for_rule_id(canonical) if canonical else FindingCategory.QUALITY
        )

        findings.append(
            Finding(
                tool="ruff",
                rule=code,
                canonical_rule_id=canonical or "",
                title=message,
                severity=_severity_for_rule(code, diagnostic.get("severity")),
                confidence=Confidence.HIGH,
                category=category,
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
    version = "2"
    rule_ids = (
        "vibecheck.quality.swallowed-error",
        "vibecheck.secrets.hardcoded",
        "vibecheck.deploy.sql-injection",
        "vibecheck.deploy.shell-injection",
    )

    def __init__(self, binary: str = "ruff", timeout: float | None = None) -> None:
        self.binary = binary
        self.timeout = timeout

    def applicability(self, context: RunnerContext) -> str | None:
        return None

    def run(self, context: RunnerContext) -> ToolResult:
        missing = missing_binary_result(self.binary)
        if missing is not None:
            return missing
        if not any(
            source.path.suffix.lower() in {".py", ".pyi"}
            for source in context.files.all_files
        ):
            return ToolResult(status=ScannerState.RAN)
        config = context.config
        with scanner_targets(
            context, suffixes=frozenset({".py", ".pyi"})
        ) as (cwd, targets):
            command = [
                self.binary,
                "check",
                "--output-format",
                "json",
                "--no-cache",
                "--isolated",
                *targets,
            ]
            return run_tool(
                command,
                cwd=cwd,
                timeout=(
                    self.timeout
                    if self.timeout is not None
                    else config.runner_timeout_seconds
                ),
                max_output_bytes=config.max_scanner_output_bytes,
                deadline_monotonic=context.deadline_monotonic,
                cancel_event=context.cancel_event,
                parser=lambda data, root: _parse_ruff_output(
                    root, data.decode("utf-8", errors="replace")
                ),
                allowed_paths=allowed_paths_for(context),
            )

    def run_with_status(self, target: RunnerContext | str | Path) -> ToolResult:
        context = (
            target if isinstance(target, RunnerContext) else context_for_root(target)
        )
        return self.run(context)


ruff_runner = RuffRunner()
