"""Tests for de-duplicating overlapping scanner findings."""

from __future__ import annotations

from vibecheck.merge import dedupe_secrets
from vibecheck.models import Confidence, Finding, Severity


def make(tool: str, rule: str, line: int, severity: Severity = Severity.HIGH) -> Finding:
    return Finding(
        id=f"{tool}:{rule}:{line}",
        tool=tool,
        rule=rule,
        title=f"{tool} {rule}",
        severity=severity,
        confidence=Confidence.HIGH,
        file="config.py",
        line=line,
        snippet="",
        plain_explanation="",
        what_could_happen="",
        fix_prompt="",
    )


def test_bandit_password_is_dropped_when_gitleaks_covers_the_same_line():
    findings = [
        make("gitleaks", "generic-api-key", 5, Severity.CRITICAL),
        make("bandit", "B105", 5, Severity.LOW),
    ]

    kept = dedupe_secrets(findings)

    assert len(kept) == 1
    assert kept[0].tool == "gitleaks"


def test_findings_on_different_lines_are_both_kept():
    findings = [
        make("gitleaks", "generic-api-key", 5, Severity.CRITICAL),
        make("bandit", "B105", 9, Severity.LOW),
    ]

    assert len(dedupe_secrets(findings)) == 2


def test_non_secret_findings_are_never_dropped():
    findings = [
        make("gitleaks", "generic-api-key", 5, Severity.CRITICAL),
        make("ruff", "E722", 5, Severity.MEDIUM),
    ]

    assert len(dedupe_secrets(findings)) == 2


def test_two_gitleaks_findings_both_survive():
    findings = [
        make("gitleaks", "aws-access-token", 3, Severity.CRITICAL),
        make("gitleaks", "generic-api-key", 3, Severity.CRITICAL),
    ]

    assert len(dedupe_secrets(findings)) == 2


def test_own_secret_check_beats_bandit_at_the_same_line():
    findings = [
        make("vibecheck", "hardcoded-secret", 11, Severity.CRITICAL),
        make("bandit", "B105", 11, Severity.LOW),
    ]

    kept = dedupe_secrets(findings)

    assert len(kept) == 1
    assert kept[0].tool == "vibecheck"


def test_swallowed_error_is_collapsed_across_tools():
    findings = [
        make("vibecheck", "swallowed-error", 27, Severity.MEDIUM),
        make("bandit", "B110", 27, Severity.LOW),
        make("eslint", "no-empty", 27, Severity.LOW),
    ]

    kept = dedupe_secrets(findings)

    assert len(kept) == 1
    assert kept[0].rule == "swallowed-error"
