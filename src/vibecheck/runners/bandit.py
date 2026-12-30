"""Bandit runner: maps ``bandit -r -f json`` issues to findings."""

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

BUNDLED_CONFIG = Path(__file__).with_name("bandit.toml")

_SEVERITY_MAP: dict[str, Severity] = {
    "CRITICAL": Severity.FIX_NOW,
    "HIGH": Severity.FIX_NOW,
    "MEDIUM": Severity.FIX_SOON,
    "LOW": Severity.MINOR,
    "UNDEFINED": Severity.MINOR,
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

_SNIPPET_LIMIT = 200


def _trim_snippet(value: object) -> str:
    text = " ".join(str(value or "").split())
    if len(text) > _SNIPPET_LIMIT:
        return text[: _SNIPPET_LIMIT - 1].rstrip() + "\u2026"
    return text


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
        message = mask_quoted_secrets(
            str(issue.get("issue_text") or f"Bandit check {rule} failed")
        )
        filename = require_relative_path(issue.get("filename"), root)
        raw_line = issue.get("line_number")
        line_number = raw_line if isinstance(raw_line, int) else None
        if filename and line_number is not None:
            location_text = f"{filename}:{line_number}"
        else:
            location_text = filename or "unknown location"

        severity = _SEVERITY_MAP.get(
            str(issue.get("issue_severity") or "").upper(), Severity.MINOR
        )
        confidence = _CONFIDENCE_MAP.get(
            str(issue.get("issue_confidence") or "").upper(), Confidence.LOW
        )
        impact = _TEST_IMPACT.get(
            rule,
            "If exploited, this weakness could compromise the application or its data.",
        )
        canonical = canonical_rule_id_for("bandit", rule)
        category = (
            category_for_rule_id(canonical) if canonical else FindingCategory.QUALITY
        )

        findings.append(
            Finding(
                tool="bandit",
                rule=rule,
                canonical_rule_id=canonical or "",
                title=message,
                severity=severity,
                confidence=confidence,
                category=category,
                file=filename,
                line=line_number,
                snippet=_trim_snippet(issue.get("code")),
                plain_explanation=message,
                what_could_happen=impact,
                fix_prompt=f"Fix Bandit {rule} at {location_text}: {message}",
            )
        )
    return findings


class BanditRunner:
    """Run Bandit and convert its JSON issues into findings."""

    name = "bandit"
    version = "1"
    rule_ids = (
        "vibecheck.secrets.hardcoded",
        "vibecheck.quality.swallowed-error",
        "vibecheck.deploy.sql-injection",
        "vibecheck.deploy.shell-injection",
        "bandit.B301",
    )

    def __init__(self, binary: str = "bandit", timeout: float | None = None) -> None:
        self.binary = binary
        self.timeout = timeout

    def applicability(self, context: RunnerContext) -> str | None:
        return None

    def run(self, context: RunnerContext) -> ToolResult:
        missing = missing_binary_result(self.binary)
        if missing is not None:
            return missing
        if not context.files.all_files:
            return ToolResult(status=ScannerState.RAN)
        config = context.config
        with scanner_targets(context) as (cwd, targets):
            command = [
                self.binary,
                "-f",
                "json",
                "-q",
                "-c",
                str(BUNDLED_CONFIG),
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
                parser=lambda data, root: _parse_bandit_output(
                    root, data.decode("utf-8", errors="replace")
                ),
                allowed_paths=allowed_paths_for(context),
            )

    def run_with_status(self, target: RunnerContext | str | Path) -> ToolResult:
        context = (
            target if isinstance(target, RunnerContext) else context_for_root(target)
        )
        return self.run(context)


bandit_runner = BanditRunner()
