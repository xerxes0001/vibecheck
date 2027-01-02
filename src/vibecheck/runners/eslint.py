"""ESLint runner for JavaScript and TypeScript.

ESLint runs with the configuration bundled in this package, so a scan needs no
plugins, no install step and no network.
"""

from __future__ import annotations

import dataclasses
import json
import os
from pathlib import Path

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
    resolve_binary,
    run_tool,
    scanner_targets,
)

BUNDLED_CONFIG = Path(__file__).resolve().parent.parent / "rules" / "eslint.config.mjs"

JS_EXTENSIONS = frozenset({".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"})
TS_EXTENSIONS = frozenset({".ts", ".tsx", ".mts", ".cts"})

_TS_PARSER_ENV = "VIBECHECK_TS_ESLINT_PARSER"


def _parser_entry(candidate: Path) -> Path | None:
    """Return the parser entry point for a file or package directory."""
    if candidate.is_file():
        return candidate
    if candidate.is_dir():
        entry = candidate / "dist" / "index.js"
        if entry.is_file():
            return entry
    return None


def _typescript_parser_path(binary: str | None) -> str | None:
    """Find an optional @typescript-eslint/parser module for TypeScript files.

    TypeScript syntax cannot be parsed by ESLint's built-in parser. When a
    parser is available (next to a globally installed ``eslint`` binary, or via
    ``VIBECHECK_TS_ESLINT_PARSER``) it is enabled; otherwise the runner skips
    TypeScript files and says so instead of reporting parse errors.
    """
    override = os.environ.get(_TS_PARSER_ENV)
    if override:
        entry = _parser_entry(Path(override).expanduser())
        if entry is not None:
            return str(entry.resolve())
    if not binary:
        return None
    resolved = Path(binary).resolve()
    parents = list(resolved.parents)
    candidates: list[Path] = []
    # Global npm install: .../lib/node_modules/eslint/bin/eslint.js
    if len(parents) > 2:
        candidates.append(parents[2] / "@typescript-eslint/parser")
    # Wrapper script in <prefix>/bin/eslint -> <prefix>/lib/node_modules/...
    if len(parents) > 1:
        candidates.append(parents[1] / "lib/node_modules/@typescript-eslint/parser")
        candidates.append(parents[1] / "node_modules/@typescript-eslint/parser")
    for candidate in candidates:
        entry = _parser_entry(candidate)
        if entry is not None:
            return str(entry.resolve())
    return None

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
        filename = require_relative_path(entry.get("filePath"), root)
        for message in entry.get("messages") or []:
            if not isinstance(message, dict):
                continue
            rule = str(message.get("ruleId") or "parse-error")
            line = message.get("line")
            line_number = line if isinstance(line, int) else None
            text = str(message.get("message") or rule).strip()
            location = (
                f"{filename}:{line_number}"
                if filename and line_number
                else (filename or "unknown")
            )

            if rule in _HIGH_RULES:
                severity = Severity.FIX_NOW
            elif int(message.get("severity") or 1) == 2:
                severity = Severity.FIX_SOON
            else:
                severity = Severity.MINOR

            explanation, impact = _RULE_INFO.get(
                rule,
                (
                    f"ESLint rule {rule} flagged this line: {text}",
                    "Left as it is, this can cause wrong behaviour at runtime.",
                ),
            )
            canonical = canonical_rule_id_for("eslint", rule)
            category = (
                category_for_rule_id(canonical) if canonical else FindingCategory.QUALITY
            )

            findings.append(
                Finding(
                    tool="eslint",
                    rule=rule,
                    canonical_rule_id=canonical or "",
                    title=text,
                    severity=severity,
                    confidence=Confidence.HIGH,
                    category=category,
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
    version = "1"
    rule_ids = (
        "vibecheck.quality.swallowed-error",
        "eslint.no-eval",
    )

    def __init__(
        self,
        binary: str = "eslint",
        config: str | Path = BUNDLED_CONFIG,
        timeout: float | None = None,
    ) -> None:
        self.binary = binary
        self.config = config
        self.timeout = timeout

    def applicability(self, context: RunnerContext) -> str | None:
        for source in context.files.all_files:
            if source.path.suffix.lower() in JS_EXTENSIONS:
                return None
        return "no JavaScript or TypeScript files"

    def run(self, context: RunnerContext) -> ToolResult:
        # Applicability comes first: a project with no JavaScript or TypeScript is
        # skipped because there is nothing to lint, whether or not eslint happens to
        # be installed on this machine.
        reason = self.applicability(context)
        if reason is not None:
            return ToolResult(status=ScannerState.SKIPPED, reason=reason)
        missing = missing_binary_result(self.binary)
        if missing is not None:
            return missing
        if not Path(self.config).is_file():
            return ToolResult(
                status=ScannerState.FAILED,
                reason="bundled eslint config is missing",
            )
        if not context.files.all_files:
            return ToolResult(status=ScannerState.RAN)
        config = context.config
        parser_path = _typescript_parser_path(resolve_binary(self.binary))
        has_typescript = any(
            source.path.suffix.lower() in TS_EXTENSIONS
            for source in context.files.all_files
        )
        has_javascript = any(
            source.path.suffix.lower() in JS_EXTENSIONS - TS_EXTENSIONS
            for source in context.files.all_files
        )
        skipped_typescript_reason = ""
        if parser_path is None and has_typescript:
            if not has_javascript:
                return ToolResult(
                    status=ScannerState.SKIPPED,
                    reason=(
                        "TypeScript files need a TypeScript parser "
                        "(@typescript-eslint/parser); skipped them"
                    ),
                )
            skipped_typescript_reason = (
                "TypeScript files need a TypeScript parser "
                "(@typescript-eslint/parser); scanned JavaScript files only"
            )
        with scanner_targets(context) as (cwd, targets):
            if skipped_typescript_reason:
                targets = tuple(
                    target
                    for target in targets
                    if Path(target).suffix.lower() not in TS_EXTENSIONS
                )
            command = [
                self.binary,
                "--config",
                str(self.config),
                "--format",
                "json",
                "--no-warn-ignored",
                "--no-ignore",
                "--no-inline-config",
                *targets,
            ]
            extra_env = {_TS_PARSER_ENV: parser_path} if parser_path else None
            result = run_tool(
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
                parser=lambda data, root: _parse_eslint_output(
                    root, data.decode("utf-8", errors="replace")
                ),
                allowed_paths=allowed_paths_for(context),
                env=extra_env,
            )
        if skipped_typescript_reason and result.status is ScannerState.RAN:
            return dataclasses.replace(result, reason=skipped_typescript_reason)
        return result

    def run_with_status(self, target: RunnerContext | str | Path) -> ToolResult:
        context = (
            target if isinstance(target, RunnerContext) else context_for_root(target)
        )
        return self.run(context)


eslint_runner = EslintRunner()
