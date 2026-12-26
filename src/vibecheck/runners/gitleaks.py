"""Gitleaks runner: finds hardcoded secrets and never prints them in full."""

from __future__ import annotations

import json
from pathlib import Path

from vibecheck.masking import mask_secret
from vibecheck.models import Confidence, Finding, Severity
from vibecheck.runners.base import ToolResult, relative_path, run_tool

_MAX_TEXT = 240


def _trim(text: object) -> str:
    value = " ".join(str(text or "").split())
    if len(value) > _MAX_TEXT:
        return value[: _MAX_TEXT - 1].rstrip() + "\u2026"
    return value


def _parse_gitleaks_output(root: str | Path, stdout: str) -> list[Finding]:
    if not (stdout or "").strip():
        # An empty report is a real result here: gitleaks writes [] when it
        # finds nothing. Anything else means the scan did not happen.
        raise ValueError("gitleaks produced no output")
    leaks = json.loads(stdout)
    if not isinstance(leaks, list):
        raise TypeError("unexpected gitleaks JSON output")

    findings: list[Finding] = []
    seen: set[str] = set()
    for leak in leaks:
        if not isinstance(leak, dict):
            continue
        rule = str(leak.get("RuleID") or "secret")
        fingerprint = str(leak.get("Fingerprint") or "")
        key = fingerprint or f"{leak.get('File')}:{rule}:{leak.get('StartLine')}"
        if key in seen:
            continue
        seen.add(key)

        filename = relative_path(leak.get("File"), root)
        line = leak.get("StartLine")
        line_number = line if isinstance(line, int) else None
        location = f"{filename}:{line_number}" if filename and line_number else (filename or "unknown")

        # The secret itself is masked here and never travels any further.
        masked = mask_secret(str(leak.get("Secret") or ""))
        description = _trim(leak.get("Description")) or f"A value matching rule {rule} was found."

        findings.append(
            Finding(
                id=f"gitleaks:{rule}:{filename or 'unknown'}:{line_number or 0}",
                tool="gitleaks",
                rule=rule,
                title=f"Hardcoded secret found ({rule})",
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                file=filename,
                line=line_number,
                snippet=masked,
                plain_explanation=(
                    f"{description} The value is shown only in part: {masked}. "
                    "Anyone who can read this file, or the history of this file, "
                    "can read the whole thing."
                ),
                what_could_happen=(
                    "Anyone with the code can use the key to act as this app or this "
                    "account, which can mean spending money, reading private data or "
                    "locking the real owner out."
                ),
                fix_prompt=(
                    f"In {location}, remove the hardcoded secret and load it from an "
                    "environment variable instead. Then rotate the key in the provider's "
                    "dashboard, because deleting it from the code does not stop someone "
                    "who already copied it. Fix only this issue, do not change other "
                    "behaviour, then tell me in simple words what you changed and how I "
                    "can test it."
                ),
            )
        )
    return findings


class GitleaksRunner:
    """Scan a folder for hardcoded credentials with Gitleaks."""

    name = "gitleaks"

    def __init__(self, binary: str = "gitleaks", timeout: float = 120.0) -> None:
        self.binary = binary
        self.timeout = timeout

    def run_with_status(self, root: str | Path) -> ToolResult:
        # --redact=0 keeps the value so it can be masked here with a short
        # recognisable fragment. The raw value is never printed or stored.
        command = [
            self.binary,
            "dir",
            str(root),
            "-f",
            "json",
            "-r",
            "-",
            "--no-banner",
            "--exit-code",
            "0",
            "--log-level",
            "error",
            "--redact=0",
        ]
        return run_tool(
            command,
            lambda stdout: _parse_gitleaks_output(root, stdout),
            timeout=self.timeout,
        )

    def run(self, root: str | Path) -> list[Finding]:
        return self.run_with_status(root).findings


gitleaks_runner = GitleaksRunner()
