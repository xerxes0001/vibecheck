"""Semgrep runner: pattern checks for mistakes common in AI-written code.

The rules are bundled in this package, so a scan never contacts the Semgrep
registry and no code leaves the machine.
"""

from __future__ import annotations

import json
from pathlib import Path

from vibecheck.models import Confidence, Finding, Severity
from vibecheck.runners.base import ToolResult, relative_path, run_tool

BUNDLED_CONFIG = Path(__file__).resolve().parent.parent / "rules" / "semgrep.yml"

_SEVERITY: dict[str, Severity] = {
    "ERROR": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "INFO": Severity.LOW,
}


# What each bundled rule actually means for the person running the app.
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


def _short_rule(check_id: str) -> str:
    """Trim Semgrep's config-path prefix down to the rule's own name."""
    marker = "vibecheck."
    position = check_id.rfind(marker)
    if position != -1:
        return check_id[position + len(marker) :]
    return check_id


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
        filename = relative_path(result.get("path"), root)
        start = result.get("start") or {}
        line = start.get("line") if isinstance(start, dict) else None
        line_number = line if isinstance(line, int) else None

        key = (rule, filename or "", line_number or 0)
        if key in seen:
            continue
        seen.add(key)

        extra = result.get("extra") or {}
        message = str(extra.get("message") or rule).strip()
        severity = _SEVERITY.get(str(extra.get("severity") or "").upper(), Severity.MEDIUM)
        location = f"{filename}:{line_number}" if filename and line_number else (filename or "unknown")

        findings.append(
            Finding(
                id=f"semgrep:{rule}:{filename or 'unknown'}:{line_number or 0}",
                tool="semgrep",
                rule=rule,
                title=message,
                severity=severity,
                confidence=Confidence.MEDIUM,
                file=filename,
                line=line_number,
                snippet="",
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

    def __init__(
        self,
        binary: str = "semgrep",
        config: str | Path = BUNDLED_CONFIG,
        timeout: float = 180.0,
    ) -> None:
        self.binary = binary
        self.config = config
        self.timeout = timeout

    def run_with_status(self, root: str | Path) -> ToolResult:
        if not Path(self.config).is_file():
            return ToolResult(status="failed", stderr="bundled semgrep rules are missing")

        command = [
            self.binary,
            "scan",
            "--json",
            "--quiet",
            "--metrics=off",
            "--disable-version-check",
            "--config",
            str(self.config),
            str(root),
        ]
        return run_tool(
            command,
            lambda stdout: _parse_semgrep_output(root, stdout),
            timeout=self.timeout,
        )

    def run(self, root: str | Path) -> list[Finding]:
        return self.run_with_status(root).findings


semgrep_runner = SemgrepRunner()
