"""Bandit runner: maps ``bandit -r -f json`` issues to findings."""

from __future__ import annotations

import json
from pathlib import Path

from vibecheck.masking import mask_quoted_secrets
from vibecheck.models import Confidence, Finding, Severity
from vibecheck.runners.base import ToolResult, relative_path, run_tool

_SEVERITY_MAP: dict[str, Severity] = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "UNDEFINED": Severity.LOW,
}

_CONFIDENCE_MAP: dict[str, Confidence] = {
    "HIGH": Confidence.HIGH,
    "MEDIUM": Confidence.MEDIUM,
    "LOW": Confidence.LOW,
    "UNDEFINED": Confidence.LOW,
}

_TEST_IMPACT: dict[str, str] = {
    "B105": "Anyone with access to the code can read the secret and impersonate the app or user.",
    "B106": "Secrets in source code leak through version control and logs.",
    "B107": "Secrets in source code leak through version control and logs.",
    "B608": "Untrusted input can change the query and expose or destroy data (SQL injection).",
}


def _parse_bandit_output(root: str | Path, stdout: str) -> list[Finding]:
    payload = json.loads(stdout or "{}")
    if not isinstance(payload, dict):
        raise TypeError("unexpected bandit JSON output")

    issues = payload.get("results") or []
    if not isinstance(issues, list):
        raise TypeError("unexpected bandit results")

    findings: list[Finding] = []
    for issue in issues:
        if not isinstance(issue, dict):
            continue
        rule = str(issue.get("test_id") or "bandit")
        # Bandit quotes the offending value in its message, so a hardcoded
        # password arrives here in full. Mask it before it goes any further.
        message = mask_quoted_secrets(
            str(issue.get("issue_text") or f"Bandit check {rule} failed")
        )
        filename = relative_path(issue.get("filename"), root)
        raw_line = issue.get("line_number")
        line_number = raw_line if isinstance(raw_line, int) else None
        if filename and line_number is not None:
            location_text = f"{filename}:{line_number}"
        else:
            location_text = filename or "unknown location"

        severity = _SEVERITY_MAP.get(
            str(issue.get("issue_severity") or "").upper(), Severity.LOW
        )
        confidence = _CONFIDENCE_MAP.get(
            str(issue.get("issue_confidence") or "").upper(), Confidence.LOW
        )
        impact = _TEST_IMPACT.get(
            rule,
            "If exploited, this weakness could compromise the application or its data.",
        )
        explanation = message

        findings.append(
            Finding(
                id=f"bandit:{rule}:{filename or 'unknown'}:{line_number or 0}",
                tool="bandit",
                rule=rule,
                title=message,
                severity=severity,
                confidence=confidence,
                file=filename,
                line=line_number,
                snippet="",
                plain_explanation=explanation,
                what_could_happen=impact,
                fix_prompt=f"Fix Bandit {rule} at {location_text}: {message}",
            )
        )
    return findings


class BanditRunner:
    """Run Bandit and convert its JSON issues into findings."""

    name = "bandit"

    def __init__(self, binary: str = "bandit", timeout: float = 60.0) -> None:
        self.binary = binary
        self.timeout = timeout

    def run_with_status(self, root: str | Path) -> ToolResult:
        root_path = Path(root)
        command = [self.binary, "-f", "json", "-q"]
        if root_path.is_dir():
            command.insert(1, "-r")
        command.append(str(root_path))
        return run_tool(
            command,
            lambda stdout: _parse_bandit_output(root, stdout),
            timeout=self.timeout,
        )

    def run(self, root: str | Path) -> list[Finding]:
        return self.run_with_status(root).findings


bandit_runner = BanditRunner()
