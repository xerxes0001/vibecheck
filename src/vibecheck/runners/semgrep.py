"""Semgrep runner for mistakes common in AI-written code.

The rules are bundled in this package, so a scan never contacts the Semgrep
registry and no code leaves the machine.
"""

from __future__ import annotations

import json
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
    run_tool,
    scanner_targets,
)

BUNDLED_CONFIG = Path(__file__).resolve().parent.parent / "rules" / "semgrep.yml"

_SEVERITY: dict[str, Severity] = {
    "ERROR": Severity.FIX_NOW,
    "WARNING": Severity.FIX_SOON,
    "INFO": Severity.MINOR,
}

_RULE_IMPACT: dict[str, str] = {
    "python.eval": (
        "Anyone who can influence that text can run their own code on this machine "
        "or server, not just the code you wrote."
    ),
    "python.exec": (
        "Anyone who can influence that text can run their own code on this machine "
        "or server, not just the code you wrote."
    ),
    "python.subprocess-shell-true": (
        "Anything a user types into that command is run by the operating system, so "
        "a value like ; rm -rf / becomes a real command."
    ),
    "python.tls-verify-disabled": (
        "The connection is no longer checked, so anyone on the network path can read "
        "or change what passes through it, including passwords and tokens."
    ),
    "python.django-mark-safe": (
        "Text a user controls is treated as trusted HTML, so it can run scripts in "
        "other visitors' browsers."
    ),
    "python.debug-true": (
        "Visitors see internal file paths and error detail, and on some setups the "
        "debug console lets them run code on the server."
    ),
    "javascript.innerhtml": (
        "Text a user controls is rendered as HTML, so it can run scripts in other "
        "visitors' browsers."
    ),
    "javascript.child-process-exec": (
        "Anything a user types into that command is run by the operating system, so a "
        "value like ; rm -rf / becomes a real command."
    ),
    "javascript.cors-open": (
        "Any website can call this API using a signed-in visitor's session and read "
        "the answer, so another site can act as your users."
    ),
}

_DEFAULT_IMPACT = (
    "Left as it is, this pattern can let someone else run code, read data or reach "
    "services they should not."
)

_SNIPPET_LIMIT = 200


def _short_rule(check_id: str) -> str:
    """Trim Semgrep's config-path prefix down to the rule's own name."""
    marker = "vibecheck."
    position = check_id.rfind(marker)
    if position != -1:
        return check_id[position + len(marker) :]
    return check_id


def _trim_snippet(text: object) -> str:
    value = " ".join(str(text or "").split())
    if len(value) > _SNIPPET_LIMIT:
        return value[: _SNIPPET_LIMIT - 1].rstrip() + "\u2026"
    return value


def _parse_semgrep_output(root: str | Path, stdout: str) -> list[Finding]:
    payload = json.loads(stdout or "{}")
    if not isinstance(payload, dict):
        raise TypeError("unexpected semgrep JSON output")

    findings: list[Finding] = []
    seen: set[tuple[str, str, int]] = set()
    for result in payload.get("results") or []:
        if not isinstance(result, dict):
            continue
        check_id = str(result.get("check_id") or "semgrep")
        rule = _short_rule(check_id)
        filename = require_relative_path(result.get("path"), root)
        start = result.get("start") or {}
        line = start.get("line") if isinstance(start, dict) else None
        line_number = line if isinstance(line, int) else None

        key = (rule, filename or "", line_number or 0)
        if key in seen:
            continue
        seen.add(key)

        extra = result.get("extra") or {}
        message = str(extra.get("message") or rule).strip()
        severity = _SEVERITY.get(str(extra.get("severity") or "").upper(), Severity.FIX_SOON)
        location = (
            f"{filename}:{line_number}"
            if filename and line_number
            else (filename or "unknown")
        )
        canonical = canonical_rule_id_for("semgrep", rule)
        category = (
            category_for_rule_id(canonical) if canonical else FindingCategory.QUALITY
        )

        findings.append(
            Finding(
                tool="semgrep",
                rule=rule,
                canonical_rule_id=canonical or "",
                title=message,
                severity=severity,
                confidence=Confidence.MEDIUM,
                category=category,
                file=filename,
                line=line_number,
                snippet=(
                    _trim_snippet(extra.get("lines"))
                    if isinstance(extra, dict)
                    else ""
                ),
                plain_explanation=message,
                what_could_happen=_RULE_IMPACT.get(rule, _DEFAULT_IMPACT),
                fix_prompt=(
                    f"In {location}, {message} Fix only this issue, do not change other "
                    "behaviour, then tell me in simple words what you changed and how I "
                    "can test it."
                ),
            )
        )
    return findings


class SemgrepRunner:
    """Run the bundled Semgrep rules over a folder."""

    name = "semgrep"
    version = "1"
    rule_ids = (
        "semgrep.python.eval",
        "semgrep.python.exec",
        "vibecheck.quality.debug-enabled",
        "vibecheck.auth.open-cors",
        "vibecheck.deploy.shell-injection",
        "semgrep.python.tls-verify-disabled",
        "semgrep.python.django-mark-safe",
        "semgrep.javascript.innerhtml",
    )

    def __init__(
        self,
        binary: str = "semgrep",
        config: str | Path = BUNDLED_CONFIG,
        timeout: float | None = None,
    ) -> None:
        self.binary = binary
        self.config = config
        self.timeout = timeout

    def applicability(self, context: RunnerContext) -> str | None:
        return None

    def run(self, context: RunnerContext) -> ToolResult:
        missing = missing_binary_result(self.binary)
        if missing is not None:
            return missing
        if not Path(self.config).is_file():
            return ToolResult(
                status=ScannerState.FAILED,
                reason="bundled semgrep rules are missing",
            )
        if not context.files.all_files:
            return ToolResult(status=ScannerState.RAN)
        config = context.config
        with scanner_targets(context) as (cwd, targets):
            command = [
                self.binary,
                "scan",
                "--json",
                "--quiet",
                "--metrics=off",
                "--disable-version-check",
                "--no-git-ignore",
                "--disable-nosem",
                "--config",
                str(self.config),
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
                parser=lambda data, root: _parse_semgrep_output(
                    root, data.decode("utf-8", errors="replace")
                ),
                allowed_paths=allowed_paths_for(context),
            )

    def run_with_status(self, target: RunnerContext | str | Path) -> ToolResult:
        context = (
            target if isinstance(target, RunnerContext) else context_for_root(target)
        )
        return self.run(context)


semgrep_runner = SemgrepRunner()
