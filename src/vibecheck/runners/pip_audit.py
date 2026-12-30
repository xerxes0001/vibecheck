"""pip-audit runner: known vulnerabilities in the project's declared packages.

pip-audit reads the requirement file and asks PyPI's advisory database about
the declared versions. It never installs, builds or modifies anything in the
scanned project. When there is no requirement file to audit, the check is
reported as skipped rather than as a clean result.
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
from vibecheck.rules import canonical_rule_id_for
from vibecheck.runners.base import (
    RunnerContext,
    ToolResult,
    allowed_paths_for,
    context_for_root,
    run_tool,
)

REQUIREMENTS_FILE = "requirements.txt"

# Advisory descriptions come from an external database and are only ever
# shown as context, never executed or trusted as instructions.
_MAX_DESCRIPTION = 300


def _trim(text: object) -> str:
    value = " ".join(str(text or "").split())
    if len(value) > _MAX_DESCRIPTION:
        return value[: _MAX_DESCRIPTION - 1].rstrip() + "\u2026"
    return value


def _parse_pip_audit_output(root: str | Path, stdout: str) -> list[Finding]:
    if not (stdout or "").strip():
        # pip-audit prints errors on stderr and can still exit 0. An empty
        # result means the audit did not happen, which is not a clean bill.
        raise ValueError("pip-audit produced no output")
    payload = json.loads(stdout)

    # pip-audit has emitted both a bare list and a {"dependencies": [...]} object.
    if isinstance(payload, list):
        dependencies = payload
    elif isinstance(payload, dict):
        dependencies = payload.get("dependencies") or []
    else:
        raise TypeError("unexpected pip-audit JSON output")

    findings: list[Finding] = []
    seen: set[str] = set()
    for dependency in dependencies:
        if not isinstance(dependency, dict):
            continue
        name = str(dependency.get("name") or "unknown-package")
        version = str(dependency.get("version") or "unknown")
        for vulnerability in dependency.get("vulns") or []:
            if not isinstance(vulnerability, dict):
                continue
            advisory = str(vulnerability.get("id") or "advisory")
            # The advisory feed repeats an entry once per alias set.
            key = f"{name}:{version}:{advisory}"
            if key in seen:
                continue
            seen.add(key)
            fix_versions = [
                str(item) for item in (vulnerability.get("fix_versions") or []) if item
            ]
            fixed = ", ".join(fix_versions)
            description = _trim(vulnerability.get("description"))

            if fix_versions:
                fix_prompt = (
                    f"In {REQUIREMENTS_FILE}, upgrade {name} from {version} to {fixed}. "
                    "Fix only this issue, do not change other behaviour, then tell me "
                    "in simple words what you changed and how I can test it."
                )
                what_could_happen = (
                    f"An attacker can exploit a known weakness in {name} {version}. "
                    f"Upgrading to {fixed} closes it."
                )
            else:
                fix_prompt = (
                    f"In {REQUIREMENTS_FILE}, replace or remove {name} {version}: no "
                    "fixed version has been published for this advisory. Fix only this "
                    "issue, then tell me in simple words what you changed and how I can "
                    "test it."
                )
                what_could_happen = (
                    f"An attacker can exploit a known weakness in {name} {version}, and "
                    "no fixed release exists yet, so the package may need replacing."
                )

            explanation = f"{name} {version} has a published security advisory ({advisory})."
            if description:
                explanation = f"{explanation} {description}"

            findings.append(
                Finding(
                    tool="pip-audit",
                    rule=advisory,
                    canonical_rule_id=canonical_rule_id_for("pip-audit", advisory) or "",
                    title=f"{name} {version} has a known vulnerability ({advisory})",
                    severity=Severity.FIX_NOW,
                    confidence=Confidence.HIGH,
                    category=FindingCategory.SUPPLY_CHAIN,
                    file=REQUIREMENTS_FILE,
                    line=None,
                    snippet="",
                    plain_explanation=explanation,
                    what_could_happen=what_could_happen,
                    fix_prompt=fix_prompt,
                )
            )
    return findings


class PipAuditRunner:
    """Audit the project's declared Python packages for known vulnerabilities."""

    name = "pip-audit"
    version = "1"
    rule_ids: tuple[str, ...] = ()
    requires_network = True

    def __init__(
        self,
        binary: str = "pip-audit",
        requirements: str = REQUIREMENTS_FILE,
        timeout: float | None = None,
    ) -> None:
        self.binary = binary
        self.requirements = requirements
        self.timeout = timeout

    def applicability(self, context: RunnerContext) -> str | None:
        if context.config.offline:
            return "offline mode"
        if any(
            source.relative == self.requirements for source in context.files.all_files
        ):
            return None
        return f"no {self.requirements} in the scanned folder"

    def run(self, context: RunnerContext) -> ToolResult:
        reason = self.applicability(context)
        if reason is not None:
            # Nothing declared to audit. Say so instead of reporting a clean result.
            return ToolResult(status=ScannerState.SKIPPED, reason=reason)
        config = context.config
        requirement_file = context.root / self.requirements
        # --disable-pip keeps pip-audit from building a throwaway environment
        # and installing the project's dependencies. It audits the declared
        # versions against the advisory database and nothing else.
        command = [
            self.binary,
            "-r",
            str(requirement_file),
            "--disable-pip",
            "--no-deps",
            "--format",
            "json",
            "--progress-spinner",
            "off",
        ]
        return run_tool(
            command,
            cwd=context.root,
            timeout=(
                self.timeout if self.timeout is not None else config.runner_timeout_seconds
            ),
            max_output_bytes=config.max_scanner_output_bytes,
            deadline_monotonic=context.deadline_monotonic,
            cancel_event=context.cancel_event,
            parser=lambda data, root: _parse_pip_audit_output(
                root, data.decode("utf-8", errors="replace")
            ),
            allowed_paths=allowed_paths_for(context),
        )

    def run_with_status(self, target: RunnerContext | str | Path) -> ToolResult:
        context = (
            target if isinstance(target, RunnerContext) else context_for_root(target)
        )
        return self.run(context)


pip_audit_runner = PipAuditRunner()
