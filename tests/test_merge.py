"""Frozen migration tests for deterministic finding merge."""

from __future__ import annotations

from vibecheck.merge import dedupe_secrets, merge_findings
from vibecheck.models import Confidence, Finding, FindingCategory, Severity


def make(
    tool: str,
    rule: str,
    *,
    canonical: str = "",
    line: int = 5,
    snippet: str = "",
    severity: Severity = Severity.FIX_SOON,
) -> Finding:
    return Finding(
        tool=tool,
        rule=rule,
        canonical_rule_id=canonical,
        title=f"{tool} {rule}",
        severity=severity,
        confidence=Confidence.HIGH,
        category=FindingCategory.SECRETS,
        file="config.py",
        line=line,
        snippet=snippet,
        plain_explanation="",
        what_could_happen="",
        fix_prompt="",
    )


def test_bandit_password_is_dropped_when_gitleaks_covers_the_same_anchor():
    findings = [
        make("gitleaks", "generic-api-key", line=5, snippet="password = 1"),
        make("bandit", "B105", line=5, snippet="password = 1"),
    ]

    kept = merge_findings(findings)

    assert len(kept) == 1
    assert kept[0].tool == "gitleaks"


def test_findings_on_different_lines_are_both_kept():
    findings = [
        make("gitleaks", "generic-api-key", line=5, snippet="a = 1"),
        make("bandit", "B105", line=9, snippet="b = 2"),
    ]

    assert len(merge_findings(findings)) == 2


def test_non_secret_findings_are_never_dropped():
    findings = [
        make("gitleaks", "generic-api-key", line=5, snippet="a"),
        make("ruff", "E722", line=5, snippet="b"),
    ]

    assert len(merge_findings(findings)) == 2


def test_same_rule_at_the_same_anchor_collapses_but_distinct_anchors_survive():
    findings = [
        make("gitleaks", "aws-access-token", line=3, snippet="one"),
        make("gitleaks", "generic-api-key", line=3, snippet="two"),
    ]

    assert len(merge_findings(findings)) == 2


def test_own_secret_check_beats_bandit_at_the_same_anchor():
    findings = [
        make("vibecheck", "hardcoded-secret", line=11, snippet="KEY = 1"),
        make("bandit", "B105", line=11, snippet="KEY = 1"),
    ]

    kept = merge_findings(findings)

    assert len(kept) == 1
    assert kept[0].tool == "vibecheck"


def test_swallowed_error_is_collapsed_across_tools():
    findings = [
        make("vibecheck", "swallowed-error", line=27, snippet="except: pass"),
        make("bandit", "B110", line=27, snippet="except: pass"),
        make("eslint", "no-empty", line=27, snippet="except: pass"),
    ]

    kept = dedupe_secrets(findings)

    assert len(kept) == 1
    assert kept[0].tool == "vibecheck"
