"""Tests for the HTML report and the JSON export."""

from __future__ import annotations

import json

from vibecheck.cli import _is_inside
from vibecheck.models import Confidence, Finding, Severity
from vibecheck.report import findings_as_json, render_html


def make_finding(**overrides):
    base = dict(
        id="gitleaks:aws:app.py:3",
        tool="gitleaks",
        rule="aws-access-token",
        title="Hardcoded secret found",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        file="app.py",
        line=3,
        snippet="AKIA************B3VC",
        plain_explanation="A key is in the file.",
        what_could_happen="Someone else can use it.",
        fix_prompt="In app.py near line 3, remove the hardcoded secret.",
    )
    base.update(overrides)
    return Finding(**base)


def test_scanned_content_is_escaped():
    finding = make_finding(
        title="<script>alert('xss')</script>",
        plain_explanation="Text from the project: <img src=x onerror=alert(1)>",
    )

    page = render_html([finding], root="<b>project</b>")

    assert "<script>alert" not in page
    assert "&lt;script&gt;alert" in page
    assert "<img src=x" not in page
    assert "&lt;img src=x" in page
    assert "<b>project</b>" not in page


def test_each_finding_has_a_copy_button_and_hidden_fix_prompt():
    page = render_html([make_finding()])

    assert "Copy fix prompt" in page
    assert 'onclick="copyFix(' in page
    assert 'id="fix-1" class="hidden"' in page
    assert "In app.py near line 3, remove the hardcoded secret." in page


def test_findings_are_grouped_by_how_soon_to_fix():
    findings = [
        make_finding(severity=Severity.CRITICAL, id="a"),
        make_finding(severity=Severity.MEDIUM, id="b", tool="ruff", rule="E722"),
        make_finding(severity=Severity.LOW, id="c", tool="ruff", rule="F841"),
    ]

    page = render_html(findings)

    assert "Fix now (1)" in page
    assert "Fix soon (1)" in page
    assert "Minor (1)" in page


def test_checks_that_did_not_run_are_named():
    page = render_html(
        [make_finding()],
        checks=[("ruff", "ran", ""), ("pip-audit", "skipped", "no requirements.txt")],
    )

    assert "no requirements.txt" in page
    assert "pip-audit did not run" in page


def test_empty_report_does_not_claim_the_project_is_safe():
    page = render_html([], checks=[("ruff", "ran", "")])

    assert "Nothing to fix" in page
    assert "not proof the project is safe" in page


def test_glossary_explains_terms_that_appear():
    finding = make_finding(what_could_happen="CORS is open to every origin.")

    page = render_html([finding])

    assert "Words in this report" in page
    assert "CORS" in page
    assert "SQL injection" not in page


def test_json_export_contains_every_field():
    payload = json.loads(findings_as_json([make_finding()]))

    assert len(payload) == 1
    assert payload[0]["severity"] == "critical"
    assert payload[0]["fix_prompt"].startswith("In app.py")
    assert set(payload[0]) == {
        "id",
        "tool",
        "rule",
        "title",
        "severity",
        "confidence",
        "file",
        "line",
        "snippet",
        "plain_explanation",
        "what_could_happen",
        "fix_prompt",
        "explained_by",
    }


def test_report_path_inside_scanned_folder_is_detected(tmp_path):
    scanned = tmp_path / "project"
    scanned.mkdir()

    assert _is_inside(scanned / "vibecheck-report.html", scanned) is True
    assert _is_inside(tmp_path / "vibecheck-report.html", scanned) is False
