"""Scanner runner registry and shared result types."""

from __future__ import annotations

from pathlib import Path

from ..detect import ProjectInfo
from ..models import CheckStatus
from . import bandit, gitleaks, pip_audit, ruff, semgrep
from .base import RawFinding, RunnerOutcome

__all__ = ["RawFinding", "RunnerOutcome", "run_scanners"]


def run_scanners(
    project: ProjectInfo,
    sandbox: Path,
    *,
    offline: bool,
) -> list[RunnerOutcome]:
    """Run all scanners in fixed order: Ruff, Bandit, pip-audit, Semgrep, Gitleaks.

    A runner failure never crashes the scan: unexpected exceptions become a
    failed outcome with a safe generic reason and no raw tool output.
    """
    outcomes: list[RunnerOutcome] = []
    for tool_id, module in (
        (ruff.TOOL_ID, ruff),
        (bandit.TOOL_ID, bandit),
        (pip_audit.TOOL_ID, pip_audit),
        (semgrep.TOOL_ID, semgrep),
        (gitleaks.TOOL_ID, gitleaks),
    ):
        try:
            outcome = module.run(project, sandbox, offline=offline)
            if not isinstance(outcome, RunnerOutcome):
                raise TypeError("runner returned an unexpected outcome type")
        except Exception:
            outcome = RunnerOutcome(
                tool=tool_id,
                status=CheckStatus.FAILED,
                reason_code="runner_error",
                reason="This check failed before it could finish.",
            )
        outcomes.append(outcome)
    return outcomes
