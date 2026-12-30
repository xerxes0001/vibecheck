"""External scanner runners."""

from vibecheck.runners.bandit import BanditRunner, bandit_runner
from vibecheck.runners.base import Runner, RunnerContext, ToolResult, run_tool
from vibecheck.runners.eslint import EslintRunner, eslint_runner
from vibecheck.runners.gitleaks import GitleaksRunner, gitleaks_runner
from vibecheck.runners.npm_audit import NpmAuditRunner, npm_audit_runner
from vibecheck.runners.pip_audit import PipAuditRunner, pip_audit_runner
from vibecheck.runners.ruff import RuffRunner, ruff_runner
from vibecheck.runners.semgrep import SemgrepRunner, semgrep_runner

__all__ = [
    "BanditRunner",
    "EslintRunner",
    "GitleaksRunner",
    "NpmAuditRunner",
    "PipAuditRunner",
    "RuffRunner",
    "Runner",
    "RunnerContext",
    "ScanRunner",
    "SemgrepRunner",
    "ToolResult",
    "all_runners",
    "bandit_runner",
    "eslint_runner",
    "gitleaks_runner",
    "npm_audit_runner",
    "pip_audit_runner",
    "ruff_runner",
    "run_tool",
    "semgrep_runner",
]

ScanRunner = Runner


def all_runners() -> tuple[Runner, ...]:
    """Return the built-in external runner instances in deterministic order."""
    return (
        bandit_runner,
        pip_audit_runner,
        gitleaks_runner,
        semgrep_runner,
        eslint_runner,
        npm_audit_runner,
        ruff_runner,
    )
