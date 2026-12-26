"""Tests for the rule catalog, fallbacks, fix prompts, and finding IDs."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

import pytest

import vibecheck
from vibecheck import explain, ids
from vibecheck.explain import RuleText, TemplateLibrary, render_fix_prompt
from vibecheck.models import Confidence, Severity

RUFF_CODES = (
    "F401",
    "F811",
    "F821",
    "F822",
    "F823",
    "F841",
    "F601",
    "F602",
    "F631",
    "F632",
    "F633",
    "F701",
    "F702",
    "F704",
    "F706",
    "F722",
    "F901",
    "invalid-syntax",
)

BANDIT_TESTS = (
    "B102",
    "B103",
    "B104",
    "B105",
    "B106",
    "B107",
    "B108",
    "B110",
    "B112",
    "B301",
    "B302",
    "B303",
    "B307",
    "B311",
    "B314",
    "B501",
    "B601",
    "B602",
    "B605",
    "B607",
    "B608",
    "B611",
    "B701",
)

RUFF_FIX_NOW = {
    "ruff/invalid-syntax",
    "ruff/F821",
    "ruff/F822",
    "ruff/F823",
    "ruff/F701",
    "ruff/F702",
    "ruff/F704",
    "ruff/F706",
    "ruff/F722",
}
RUFF_MINOR = {"ruff/F401", "ruff/F841"}
BANDIT_FIX_NOW = {
    "bandit/B105",
    "bandit/B106",
    "bandit/B107",
    "bandit/B102",
    "bandit/B307",
    "bandit/B301",
    "bandit/B302",
    "bandit/B608",
    "bandit/B611",
    "bandit/B501",
    "bandit/B601",
    "bandit/B602",
    "bandit/B605",
    "bandit/B701",
}
PIP_AUDIT_RULE = "pip-audit/vulnerable-dependency"
GITLEAKS_RULE_IDS = {
    "gitleaks/vibecheck-aws-access-token",
    "gitleaks/vibecheck-github-pat",
    "gitleaks/vibecheck-slack-token",
    "gitleaks/vibecheck-stripe-key",
    "gitleaks/vibecheck-google-api-key",
    "gitleaks/vibecheck-private-key",
}
SEMGREP_CATEGORIES = {
    "semgrep/vibecheck-py-verify-false": "tls-verify",
    "semgrep/vibecheck-js-innerhtml-assignment": "xss",
    "semgrep/vibecheck-sql-string-building": "sql-injection",
    "semgrep/vibecheck-js-eval": "code-execution",
    "semgrep/vibecheck-js-child-process-exec-interpolation": "command-injection",
    "semgrep/vibecheck-py-subprocess-shell-true": "command-injection",
}
SEMGREP_RULE_IDS = set(SEMGREP_CATEGORIES)
PHASE3_RULE_IDS = GITLEAKS_RULE_IDS | SEMGREP_RULE_IDS


@pytest.fixture(scope="module")
def library() -> TemplateLibrary:
    return TemplateLibrary.load_bundled()


def _joined(rule: RuleText) -> str:
    return " ".join(
        (
            rule.title,
            rule.problem,
            rule.plain_explanation,
            rule.what_could_happen,
        )
    )


def test_catalog_covers_every_enabled_rule(library: TemplateLibrary) -> None:
    expected = (
        {f"ruff/{code}" for code in RUFF_CODES}
        | {f"bandit/{test}" for test in BANDIT_TESTS}
        | {PIP_AUDIT_RULE}
        | PHASE3_RULE_IDS
    )
    assert len(expected) == 54
    assert set(library.rule_ids) == expected
    assert len(library) == 54
    for rule_id in expected:
        rule = library.resolve(rule_id)
        assert isinstance(rule, RuleText)
        assert rule.unknown is False
        assert rule.title.strip()
        assert rule.problem.strip()
        assert rule.plain_explanation.strip()
        assert rule.what_could_happen.strip()
        assert rule.category.strip()
        assert not rule.problem.endswith(".")
        assert "\n" not in _joined(rule)
        assert "\x1b" not in _joined(rule)
        assert isinstance(rule.severity, Severity)
        assert isinstance(rule.confidence, Confidence)


def test_catalog_severity_and_confidence_mappings(library: TemplateLibrary) -> None:
    fix_now = set(RUFF_FIX_NOW) | set(BANDIT_FIX_NOW) | PHASE3_RULE_IDS
    fix_soon = (
        ({f"ruff/{code}" for code in RUFF_CODES} - RUFF_FIX_NOW - RUFF_MINOR)
        | ({f"bandit/{test}" for test in BANDIT_TESTS} - BANDIT_FIX_NOW)
        | {PIP_AUDIT_RULE}
    )
    minor = set(RUFF_MINOR)
    assert len(fix_now) == 35
    assert len(fix_soon) == 17
    assert len(minor) == 2
    assert len(fix_now | fix_soon | minor) == 54

    for rule_id in fix_now:
        assert library.resolve(rule_id).severity is Severity.FIX_NOW, rule_id
    for rule_id in fix_soon:
        assert library.resolve(rule_id).severity is Severity.FIX_SOON, rule_id
    for rule_id in minor:
        assert library.resolve(rule_id).severity is Severity.MINOR, rule_id

    possible = {"bandit/B608", "bandit/B112"}
    for rule_id in fix_now | fix_soon | minor:
        expected = Confidence.POSSIBLE if rule_id in possible else Confidence.HIGH
        assert library.resolve(rule_id).confidence is expected, rule_id


def test_catalog_categories(library: TemplateLibrary) -> None:
    for rule_id in ("bandit/B105", "bandit/B106", "bandit/B107"):
        assert library.resolve(rule_id).category == "secret"
    for rule_id in ("bandit/B608", "bandit/B611"):
        assert library.resolve(rule_id).category == "sql-injection"
    assert library.resolve("bandit/B501").category == "tls-verify"
    for rule_id in ("bandit/B110", "bandit/B112"):
        assert library.resolve(rule_id).category == "swallowed-error"
    pip = library.resolve(PIP_AUDIT_RULE)
    assert pip.severity is Severity.FIX_SOON
    assert pip.confidence is Confidence.HIGH
    assert pip.category == "vulnerable-dependency"
    for rule_id in GITLEAKS_RULE_IDS:
        assert library.resolve(rule_id).category == "secret", rule_id
    for rule_id, category in SEMGREP_CATEGORIES.items():
        assert library.resolve(rule_id).category == category, rule_id
    for rule_id in PHASE3_RULE_IDS:
        rule = library.resolve(rule_id)
        assert rule.severity is Severity.FIX_NOW, rule_id
        assert rule.confidence is Confidence.HIGH, rule_id


def test_pip_audit_placeholders_are_filled_and_safe(library: TemplateLibrary) -> None:
    rule = library.resolve(
        PIP_AUDIT_RULE,
        {
            "package": "requests",
            "version": "2.19.0",
            "vuln_ids": "CVE-2023-32681",
            "fix_versions": "2.31.0",
        },
    )
    assert rule.unknown is False
    text = _joined(rule)
    for value in ("requests", "2.19.0", "CVE-2023-32681", "2.31.0"):
        assert value in text
    assert "{" not in text
    assert "}" not in text
    assert "requests" in rule.title
    assert "2.19.0" in rule.title

    missing = library.resolve(PIP_AUDIT_RULE)
    missing_text = _joined(missing)
    assert "{" not in missing_text
    assert "}" not in missing_text
    assert missing.unknown is False

    weird = library.resolve(
        PIP_AUDIT_RULE,
        {
            "package": "pkg\x1b[31m\n{evil}",
            "version": "1.0",
            "vuln_ids": "ghp_" + "a" * 36,
            "fix_versions": "2.0",
        },
    )
    weird_text = _joined(weird)
    assert "\x1b" not in weird_text
    assert "\n" not in weird_text
    assert "ghp_" not in weird_text
    assert "[REDACTED]" in weird_text


def test_unknown_rule_fallback(library: TemplateLibrary) -> None:
    fallback = library.resolve("ruff/NOT_A_RULE")
    assert fallback.unknown is True
    assert fallback.severity is Severity.FIX_SOON
    assert fallback.confidence is Confidence.POSSIBLE
    assert fallback.category == "unknown:ruff/NOT_A_RULE"
    assert fallback.title.strip()
    assert fallback.problem.strip()
    assert fallback.plain_explanation.strip()
    assert fallback.what_could_happen.strip()
    assert not fallback.problem.endswith(".")
    assert "ruff/NOT_A_RULE" in fallback.title
    expected_prompt = (
        "In app.py near line 7, "
        f"{fallback.problem}. Fix only this issue, do not change other behaviour, "
        "then tell me in simple words what you changed and how I can test it."
    )
    assert render_fix_prompt("app.py", 7, fallback.problem) == expected_prompt

    weird = library.resolve("\x1b[31mruff/X\nSECRET")
    assert weird.unknown is True
    assert weird.category.startswith("unknown:")
    assert "\x1b" not in weird.category
    assert "\n" not in weird.category


def test_render_fix_prompt_exact_format() -> None:
    expected = (
        "In app.py near line 12, a name is used but never defined. "
        "Fix only this issue, do not change other behaviour, then tell me in "
        "simple words what you changed and how I can test it."
    )
    assert render_fix_prompt("app.py", 12, "a name is used but never defined") == expected
    assert render_fix_prompt("app.py", 12, "a name is used but never defined.  ") == expected
    assert render_fix_prompt("app.py", 12, "a name is used but never defined...") == expected


def test_from_path_valid_and_malformed(tmp_path: Path) -> None:
    valid = """
[rules."demo/R1"]
title = "Demo {thing}"
severity = "fix_soon"
confidence = "possible"
problem = "a demo problem occurs"
plain_explanation = "Braces {unknown} and a stray { stay safe."
what_could_happen = "Nothing bad happens."
category = "demo-category"
"""
    path = tmp_path / "catalog.toml"
    path.write_text(valid, encoding="utf-8")
    custom = TemplateLibrary.from_path(path)
    resolved = custom.resolve("demo/R1", {"thing": "widget"})
    assert resolved.unknown is False
    assert resolved.title == "Demo widget"
    assert resolved.severity is Severity.FIX_SOON
    assert resolved.confidence is Confidence.POSSIBLE
    assert "{unknown}" in resolved.plain_explanation
    missing_metadata = custom.resolve("demo/R1")
    assert "{thing}" in missing_metadata.title

    bad_cases = [
        "not valid = [toml",
        'rules = "nope"',
        "[other]\nkey = 1\n",
        "[rules]\n",
        """
[rules."demo/R1"]
title = "Demo"
severity = "fix_soon"
confidence = "high"
problem = "a problem"
plain_explanation = "text"
what_could_happen = "text"
""",
        """
[rules."demo/R1"]
title = "Demo"
severity = "critical"
confidence = "high"
problem = "a problem"
plain_explanation = "text"
what_could_happen = "text"
category = "demo"
""",
        """
[rules."demo/R1"]
title = "Demo"
severity = "fix_soon"
confidence = "certain"
problem = "a problem"
plain_explanation = "text"
what_could_happen = "text"
category = "demo"
""",
        """
[rules."demo/R1"]
title = "Demo"
severity = "fix_soon"
confidence = "high"
problem = "a problem"
plain_explanation = "text"
what_could_happen = "text"
category = "demo"
extra = "nope"
""",
        """
[rules."demo/R1"]
title = ""
severity = "fix_soon"
confidence = "high"
problem = "a problem"
plain_explanation = "text"
what_could_happen = "text"
category = "demo"
""",
    ]
    for index, content in enumerate(bad_cases):
        bad_path = tmp_path / f"bad-{index}.toml"
        bad_path.write_text(content, encoding="utf-8")
        with pytest.raises(ValueError):
            TemplateLibrary.from_path(bad_path)

    with pytest.raises(ValueError):
        TemplateLibrary.from_path(tmp_path / "missing.toml")


def test_finding_ids_are_deterministic() -> None:
    expected = "vc-" + hashlib.sha256(b"ruff/F821\x1fapp.py\x1f10\x1fcategory-x").hexdigest()[:10]
    first = ids.finding_id("ruff/F821", "app.py", 10, "title", "category-x")
    assert first == expected
    assert re.fullmatch(r"vc-[0-9a-f]{10}", first)
    assert first == ids.finding_id("ruff/F821", "app.py", 10, "other title", "category-x")
    assert first != ids.finding_id("ruff/F821", "app.py", 11, "title", "category-x")
    assert first != ids.finding_id("ruff/F821", "other.py", 10, "title", "category-x")
    by_title = ids.finding_id("ruff/F821", "app.py", 10, "title")
    assert by_title == ids.finding_id("ruff/F821", "app.py", 10, "title", "")
    assert by_title != ids.finding_id("ruff/F821", "app.py", 10, "other title", "")
    assert by_title != ids.finding_id("ruff/F821", "app.py", 10, "title", "category-x")


def test_bandit_ini_content() -> None:
    package_dir = Path(vibecheck.__file__).resolve().parent
    ini_path = package_dir / "rules" / "bandit.ini"
    assert ini_path.read_text(encoding="utf-8") == "[bandit]\n"


def test_explain_exports() -> None:
    assert explain.TemplateLibrary is TemplateLibrary
