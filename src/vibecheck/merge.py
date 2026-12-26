"""Normalise and de-duplicate findings from several scanners.

Scanners overlap. The same hardcoded password is reported by Bandit as a
password problem and by Gitleaks as a leaked secret, at the same file and line.
Two cards for one problem makes the report harder to act on, so the secret
finding wins: it carries the rotation advice, and it ranks higher.
"""

from __future__ import annotations

from collections.abc import Sequence

from vibecheck.models import Finding

# Rules that mean "there is a hardcoded credential here".
_SECRET_RULES = frozenset(
    {
        "B105",
        "B106",
        "B107",
        "S105",
        "S106",
        "S107",
        "generic-api-key",
        "aws-access-token",
        "aws-secret-key",
        "stripe-access-token",
        "private-key",
    }
)


def _is_secret(finding: Finding) -> bool:
    return finding.tool == "gitleaks" or finding.rule in _SECRET_RULES


def dedupe_secrets(findings: Sequence[Finding]) -> list[Finding]:
    """Drop a password-style finding when a secret finding covers the same line."""
    secret_locations = {
        (finding.file, finding.line)
        for finding in findings
        if finding.tool == "gitleaks" and finding.file and finding.line is not None
    }

    kept: list[Finding] = []
    for finding in findings:
        covered = (
            finding.tool != "gitleaks"
            and _is_secret(finding)
            and finding.file
            and finding.line is not None
            and (finding.file, finding.line) in secret_locations
        )
        if not covered:
            kept.append(finding)
    return kept
