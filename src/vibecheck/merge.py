"""Normalise and de-duplicate findings from several scanners.

Scanners overlap. The same hardcoded password is reported by Bandit as a
password problem, by Gitleaks as a leaked secret, and by our own check as a
literal in the code. Three cards for one problem makes the report harder to act
on, so findings that describe the same thing at the same line are collapsed to
the most useful one.
"""

from __future__ import annotations

from collections.abc import Sequence

from vibecheck.models import Finding, Severity

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 1,
    Severity.LOW: 2,
    Severity.MEDIUM: 3,
    Severity.HIGH: 4,
    Severity.CRITICAL: 5,
}

# Which tool to believe when two findings describe the same problem.
_TOOL_RANK: dict[str, int] = {"gitleaks": 3, "vibecheck": 2}

# Rules that describe a hardcoded credential.
_SECRET_RULES = frozenset(
    {
        "B105",
        "B106",
        "B107",
        "S105",
        "S106",
        "S107",
        "hardcoded-secret",
        "generic-api-key",
        "aws-access-token",
        "aws-secret-key",
        "stripe-access-token",
        "private-key",
    }
)

# Rules that describe an error being caught and dropped.
_SWALLOWED_RULES = frozenset({"B110", "no-empty", "swallowed-error"})


def _family(finding: Finding) -> str | None:
    if finding.tool == "gitleaks" or finding.rule in _SECRET_RULES:
        return "secret"
    if finding.rule in _SWALLOWED_RULES:
        return "swallowed-error"
    return None


def _score(finding: Finding) -> tuple[int, int]:
    return (_SEVERITY_RANK.get(finding.severity, 0), _TOOL_RANK.get(finding.tool, 1))


def dedupe_secrets(findings: Sequence[Finding]) -> list[Finding]:
    """Collapse the same problem reported by different tools at the same line.

    Findings from the same tool are left alone: one line can genuinely hold two
    different secrets, and dropping one of them would hide a real problem.
    """
    by_group: dict[tuple[str, int, str], list[Finding]] = {}
    kept: list[Finding] = []

    for finding in findings:
        family = _family(finding)
        if family is None or finding.file is None or finding.line is None:
            kept.append(finding)
            continue
        by_group.setdefault((finding.file, finding.line, family), []).append(finding)

    for group in by_group.values():
        winner = max(group, key=_score)
        kept.extend(item for item in group if item.tool == winner.tool)

    return kept
