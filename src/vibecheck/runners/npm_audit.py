"""npm audit runner: known vulnerabilities in a project's npm packages.

npm audit only reads the lockfile and asks the registry for advisories. It
never installs anything and never writes to the scanned folder, so it runs
only when a package-lock.json already exists. Without one the check is
reported as skipped rather than as a clean result.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from vibecheck.models import (
    Confidence,
    Finding,
    FindingCategory,
    ScannerState,
    Severity,
)
from vibecheck.rules import canonical_rule_id_for
from vibecheck.runners.base import (
    RunnerContext,
    ToolResult,
    allowed_paths_for,
    context_for_root,
    run_tool,
)

LOCKFILE = "package-lock.json"

_SEVERITY: dict[str, Severity] = {
    "critical": Severity.FIX_NOW,
    "high": Severity.FIX_NOW,
    "moderate": Severity.FIX_SOON,
    "low": Severity.MINOR,
    "info": Severity.MINOR,
}

_GHSA = re.compile(r"(GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})", re.IGNORECASE)


def _advisory_id(advisory: dict[str, object], name: str) -> str:
    match = _GHSA.search(str(advisory.get("url") or ""))
    if match:
        return match.group(1).upper()
    source = advisory.get("source")
    return f"npm-{source}" if source else f"{name}-advisory"


def _parse_npm_audit_output(root: str | Path, stdout: str) -> list[Finding]:
    if not (stdout or "").strip():
        raise ValueError("npm audit produced no output")
    payload = json.loads(stdout)
    if not isinstance(payload, dict):
        raise TypeError("unexpected npm audit JSON output")

    vulnerabilities = payload.get("vulnerabilities") or {}
    if not isinstance(vulnerabilities, dict):
        raise TypeError("unexpected npm audit vulnerabilities section")

    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    for name, entry in vulnerabilities.items():
        if not isinstance(entry, dict):
            continue
        severity = _SEVERITY.get(str(entry.get("severity") or ""), Severity.FIX_SOON)

        fix = entry.get("fixAvailable")
        fixed_version = ""
        if isinstance(fix, dict):
            fixed_version = str(fix.get("version") or "")

        advisories = [item for item in entry.get("via") or [] if isinstance(item, dict)]
        if not advisories:
            advisories = [
                {
                    "title": f"{name} has a known vulnerability",
                    "range": entry.get("range") or "",
                    "url": "",
                }
            ]

        for advisory in advisories:
            advisory_id = _advisory_id(advisory, str(name))
            key = (str(name), advisory_id)
            if key in seen:
                continue
            seen.add(key)

            title = str(advisory.get("title") or f"{name} has a known vulnerability")
            affected = str(advisory.get("range") or entry.get("range") or "")
            url = str(advisory.get("url") or "")

            if fixed_version:
                fix_prompt = (
                    f"In package.json, upgrade {name} to {fixed_version} and run npm "
                    "install to refresh the lockfile. Fix only this issue, do not change "
                    "other behaviour, then tell me in simple words what you changed and "
                    "how I can test it."
                )
            else:
                fix_prompt = (
                    f"In package.json, replace or remove {name}: no fixed version is "
                    "available for this advisory. Fix only this issue, then tell me in "
                    "simple words what you changed and how I can test it."
                )

            explanation = f"{name} has a published advisory: {title}."
            if affected:
                explanation += f" Affected versions: {affected}."
            if url:
                explanation += f" Details: {url}"

            findings.append(
                Finding(
                    tool="npm-audit",
                    rule=advisory_id,
                    canonical_rule_id=canonical_rule_id_for("npm-audit", advisory_id) or "",
                    title=f"{name}: {title}",
                    severity=severity,
                    confidence=Confidence.HIGH,
                    category=FindingCategory.SUPPLY_CHAIN,
                    file=LOCKFILE,
                    line=None,
                    snippet="",
                    plain_explanation=explanation,
                    what_could_happen=(
                        f"An attacker can use the known weakness in {name} against this "
                        "app. Upgrading is usually the whole fix."
                    ),
                    fix_prompt=fix_prompt,
                )
            )
    return findings


class NpmAuditRunner:
    """Audit a project's npm dependencies using its existing lockfile."""

    name = "npm-audit"
    version = "1"
    rule_ids: tuple[str, ...] = ()
    requires_network = True

    def __init__(
        self,
        binary: str = "npm",
        lockfile: str = LOCKFILE,
        timeout: float | None = None,
    ) -> None:
        self.binary = binary
        self.lockfile = lockfile
        self.timeout = timeout

    def applicability(self, context: RunnerContext) -> str | None:
        if context.config.offline:
            return "offline mode"
        if any(
            source.relative == self.lockfile for source in context.files.all_files
        ):
            return None
        return f"no {self.lockfile} to audit"

    def run(self, context: RunnerContext) -> ToolResult:
        reason = self.applicability(context)
        if reason is not None:
            return ToolResult(status=ScannerState.SKIPPED, reason=reason)
        config = context.config
        command = [self.binary, "audit", "--json", "--registry=https://registry.npmjs.org/"]
        return run_tool(
            command,
            cwd=context.root,
            timeout=(
                self.timeout if self.timeout is not None else config.runner_timeout_seconds
            ),
            max_output_bytes=config.max_scanner_output_bytes,
            deadline_monotonic=context.deadline_monotonic,
            cancel_event=context.cancel_event,
            parser=lambda data, root: _parse_npm_audit_output(
                root, data.decode("utf-8", errors="replace")
            ),
            allowed_paths=allowed_paths_for(context),
        )

    def run_with_status(self, target: RunnerContext | str | Path) -> ToolResult:
        context = (
            target if isinstance(target, RunnerContext) else context_for_root(target)
        )
        return self.run(context)


npm_audit_runner = NpmAuditRunner()
