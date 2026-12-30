"""Gitleaks runner: finds hardcoded secrets and never prints them in full."""

from __future__ import annotations

import json
from pathlib import Path

from vibecheck.masking import mask_secret
from vibecheck.models import (
    Confidence,
    Finding,
    FindingCategory,
    ScannerState,
    Severity,
)
from vibecheck.redaction import redact_text
from vibecheck.rules import canonical_rule_id_for
from vibecheck.runners.base import (
    RunnerContext,
    ToolResult,
    allowed_paths_for,
    context_for_root,
    missing_binary_result,
    require_relative_path,
    run_tool,
    snapshot_mirror,
)

BUNDLED_CONFIG = Path(__file__).with_name("gitleaks.toml")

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

        filename = require_relative_path(leak.get("File"), root)
        start_line = leak.get("StartLine")
        line_number = start_line if isinstance(start_line, int) else None
        end_raw = leak.get("EndLine")
        end_line = (
            end_raw
            if isinstance(end_raw, int) and line_number is not None and end_raw >= line_number
            else None
        )
        location = (
            f"{filename}:{line_number}"
            if filename and line_number
            else (filename or "unknown")
        )

        # The secret itself is masked here and never travels any further.
        masked = mask_secret(str(leak.get("Secret") or ""))
        description = _trim(redact_text(str(leak.get("Description") or ""))) or (
            f"A value matching rule {rule} was found."
        )
        canonical = (
            canonical_rule_id_for("gitleaks", rule) or "vibecheck.secrets.hardcoded"
        )

        findings.append(
            Finding(
                tool="gitleaks",
                rule=rule,
                canonical_rule_id=canonical,
                title=f"Hardcoded secret found ({rule})",
                severity=Severity.FIX_NOW,
                confidence=Confidence.HIGH,
                category=FindingCategory.SECRETS,
                file=filename,
                line=line_number,
                end_line=end_line,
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
    version = "1"
    rule_ids = ("vibecheck.secrets.hardcoded",)

    def __init__(self, binary: str = "gitleaks", timeout: float | None = None) -> None:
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
        # Gitleaks only accepts one directory target, so scan a private mirror
        # of the snapshot instead of the raw target tree.
        with snapshot_mirror(context) as mirror:
            command = [
                self.binary,
                "dir",
                str(mirror),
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
                "--config",
                str(BUNDLED_CONFIG),
            ]
            return run_tool(
                command,
                cwd=mirror,
                timeout=(
                    self.timeout
                    if self.timeout is not None
                    else config.runner_timeout_seconds
                ),
                max_output_bytes=config.max_scanner_output_bytes,
                deadline_monotonic=context.deadline_monotonic,
                cancel_event=context.cancel_event,
                parser=lambda data, root: _parse_gitleaks_output(
                    root, data.decode("utf-8", errors="replace")
                ),
                allowed_paths=allowed_paths_for(context),
            )

    def run_with_status(self, target: RunnerContext | str | Path) -> ToolResult:
        context = (
            target if isinstance(target, RunnerContext) else context_for_root(target)
        )
        return self.run(context)


gitleaks_runner = GitleaksRunner()
