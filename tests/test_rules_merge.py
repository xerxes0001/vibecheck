"""Tests for canonical rule identity and deterministic merge."""

from __future__ import annotations

from vibecheck.merge import merge_findings, sort_findings
from vibecheck.models import Confidence, Finding, FindingCategory, Severity
from vibecheck.rules import (
    canonical_rule_id_for,
    canonicalize_finding,
    get_rule,
    list_rules,
)


def make(
    tool: str,
    rule: str,
    *,
    canonical: str = "",
    file: str | None = "config.py",
    line: int | None = 5,
    end_line: int | None = None,
    snippet: str = "",
    symbol: str | None = None,
    severity: Severity = Severity.FIX_NOW,
    confidence: Confidence = Confidence.HIGH,
    title: str = "",
) -> Finding:
    return Finding(
        tool=tool,
        rule=rule,
        canonical_rule_id=canonical,
        title=title or f"{tool} {rule}",
        severity=severity,
        confidence=confidence,
        category=FindingCategory.SECRETS,
        file=file,
        line=line,
        end_line=end_line,
        snippet=snippet,
        symbol=symbol,
        plain_explanation="explanation",
        what_could_happen="impact",
        fix_prompt="fix",
    )


def test_same_fingerprint_at_different_lines_collapses():
    first = make("gitleaks", "generic-api-key", line=5, snippet='KEY = "********"')
    second = make("bandit", "B105", line=30, snippet='KEY = "********"')

    merged = merge_findings([first, second])

    assert len(merged) == 1
    assert merged[0].tool == "gitleaks"


def test_overlapping_unanchored_line_ranges_collapse():
    first = make("bandit", "B105", line=10, end_line=12, snippet="")
    second = make("ruff", "S105", line=12, end_line=15, snippet="")

    merged = merge_findings([first, second])

    assert len(merged) == 1
    assert merged[0].tool == "bandit"


def test_non_overlapping_unanchored_ranges_are_kept():
    first = make("bandit", "B105", line=10, end_line=12, snippet="")
    second = make("ruff", "S105", line=20, end_line=22, snippet="")

    assert len(merge_findings([first, second])) == 2


def test_different_rules_on_one_line_are_both_kept():
    secret = make("vibecheck", "hardcoded-secret", line=5, snippet="KEY = 1")
    error = make(
        "vibecheck",
        "swallowed-error",
        canonical="vibecheck.quality.swallowed-error",
        line=5,
        snippet="except: pass",
    )

    assert len(merge_findings([secret, error])) == 2


def test_path_separators_and_dot_prefix_are_normalized():
    first = make("vibecheck", "hardcoded-secret", file="./src\\config.py", snippet="KEY")
    second = make("bandit", "B105", file="src/config.py", snippet="KEY")

    merged = merge_findings([first, second])

    assert len(merged) == 1
    assert merged[0].file == "src/config.py"


def test_unknown_rule_gets_a_stable_canonical_id():
    finding = make("custom-tool", "odd rule!", canonical="", snippet="x")
    # Force the unknown source rule through canonicalization.
    object.__setattr__(finding, "canonical_rule_id", "custom-tool.odd rule!")
    canonical = canonicalize_finding(
        make("custom-tool", "odd rule!", canonical="", snippet="x")
    )

    assert canonical.canonical_rule_id == "custom-tool.odd-rule"


def test_source_priority_prefers_vibecheck_over_gitleaks():
    native = make("vibecheck", "hardcoded-secret", snippet="KEY")
    external = make("gitleaks", "generic-api-key", snippet="KEY")

    assert merge_findings([external, native])[0].tool == "vibecheck"
    assert merge_findings([native, external])[0].tool == "vibecheck"


def test_source_priority_rungs_are_frozen():
    cases = [
        ("gitleaks", "generic-api-key", "semgrep", "some-rule"),
        ("semgrep", "some-rule", "bandit", "some-rule"),
        ("bandit", "some-rule", "ruff", "some-rule"),
        ("ruff", "some-rule", "ai", "ai-slug"),
        ("ai", "ai-slug", "mystery", "weird"),
    ]
    for higher_tool, higher_rule, lower_tool, lower_rule in cases:
        higher = make(
            higher_tool,
            higher_rule,
            canonical="vibecheck.secrets.hardcoded",
            snippet="KEY",
        )
        lower = make(
            lower_tool,
            lower_rule,
            canonical="vibecheck.secrets.hardcoded",
            snippet="KEY",
        )
        merged = merge_findings([lower, higher])
        assert merged[0].tool == higher_tool, (higher_tool, lower_tool)


def test_equal_priority_uses_confidence():
    confident = make("ruff", "F841", canonical="x.rule", snippet="x", confidence=Confidence.HIGH)
    unsure = make("eslint", "no-unused-vars", canonical="x.rule", snippet="x", confidence=Confidence.LOW)

    assert merge_findings([unsure, confident])[0].tool == "ruff"


def test_merge_order_is_independent_of_input_order():
    findings = [
        make("vibecheck", "hardcoded-secret", line=1, snippet="a"),
        make("vibecheck", "swallowed-error", canonical="vibecheck.quality.swallowed-error", line=9, snippet="b"),
        make("ruff", "E722", line=3, snippet="c"),
    ]

    forward = [finding.id for finding in merge_findings(findings)]
    reverse = [finding.id for finding in merge_findings(reversed(findings))]

    assert forward == reverse
    assert len(forward) == 3


def test_findings_sort_by_severity_file_line_and_absent_last():
    findings = [
        make("vibecheck", "hardcoded-secret", file="b.py", line=2, severity=Severity.MINOR, snippet="x"),
        make("vibecheck", "hardcoded-secret", file=None, line=None, severity=Severity.FIX_NOW, snippet="y"),
        make("vibecheck", "hardcoded-secret", file="a.py", line=10, severity=Severity.FIX_NOW, snippet="z"),
        make("vibecheck", "hardcoded-secret", file="a.py", line=2, severity=Severity.FIX_NOW, snippet="w"),
    ]

    ordered = sort_findings(findings)

    assert [item.file for item in ordered] == ["a.py", "a.py", None, "b.py"]
    assert ordered[0].line == 2
    assert ordered[1].line == 10


def test_retains_rule_provenance_of_the_winner():
    native = make("vibecheck", "hardcoded-secret", snippet="KEY")
    external = make("gitleaks", "generic-api-key", snippet="KEY")

    survivor = merge_findings([external, native])[0]

    assert survivor.rule == "hardcoded-secret"
    assert survivor.tool == "vibecheck"


def test_canonicalize_finding_maps_known_aliases():
    cases = [
        ("vibecheck", "hardcoded-secret", "vibecheck.secrets.hardcoded"),
        ("gitleaks", "any-secret-rule", "vibecheck.secrets.hardcoded"),
        ("bandit", "B608", "vibecheck.deploy.sql-injection"),
        ("ruff", "E722", "vibecheck.quality.swallowed-error"),
        ("semgrep", "python.eval", "semgrep.python.eval"),
        ("vibecheck", "cors-open", "vibecheck.auth.open-cors"),
    ]
    for tool, rule, expected in cases:
        canonical = canonicalize_finding(make(tool, rule, snippet="x"))
        assert canonical.canonical_rule_id == expected
        assert canonical_rule_id_for(tool, rule) == expected


def test_canonicalize_finding_recomputes_fingerprint_for_new_canonical():
    finding = make("bandit", "B105", snippet="KEY = 1")
    canonical = canonicalize_finding(finding)

    assert canonical.canonical_rule_id == "vibecheck.secrets.hardcoded"
    assert canonical.fingerprint != finding.fingerprint
    assert canonical.id == "vc_" + canonical.fingerprint[:16]


def test_get_rule_returns_metadata_and_unknown_raises():
    rule = get_rule("vibecheck.secrets.hardcoded")

    assert rule.category is FindingCategory.SECRETS
    assert rule.source == "builtin"
    assert rule.severity is Severity.FIX_NOW

    import pytest

    with pytest.raises(KeyError):
        get_rule("vibecheck.not.a.rule")


def test_list_rules_filters_by_category_and_source():
    secrets = list_rules(category=FindingCategory.SECRETS)
    external = list_rules(source="external")

    assert secrets
    assert all(rule.category is FindingCategory.SECRETS for rule in secrets)
    assert external
    assert all(rule.source == "external" for rule in external)
    assert [rule.id for rule in list_rules()] == sorted(rule.id for rule in list_rules())
