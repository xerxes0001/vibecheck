"""Tests for the markup-safe Rich terminal renderer."""

from __future__ import annotations

import json
from io import StringIO
from pathlib import Path

from rich.console import Console

from vibecheck.models import (
    Confidence,
    DeployReadiness,
    DeployState,
    Finding,
    FindingCategory,
    ProjectProfile,
    ScanReport,
    ScanSummary,
    Severity,
    VerifyReport,
    scan_report_from_dict,
    verify_report_from_dict,
)
from vibecheck.report import render_report, render_verify_report

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "report"


def load_scan() -> ScanReport:
    payload = json.loads((FIXTURES / "scan-report.json").read_text(encoding="utf-8"))
    return scan_report_from_dict(payload)


def load_verify() -> VerifyReport:
    payload = json.loads((FIXTURES / "verify-report.json").read_text(encoding="utf-8"))
    return verify_report_from_dict(payload)


def render_with(renderer, report) -> str:
    stream = StringIO()
    console = Console(
        file=stream,
        width=140,
        no_color=True,
        force_terminal=False,
        highlight=False,
        markup=False,
    )
    renderer(report, console=console)
    return stream.getvalue()


def make_finding(**overrides) -> Finding:
    values = {
        "tool": "vibecheck",
        "rule": "hardcoded-secret",
        "canonical_rule_id": "vibecheck.secrets.hardcoded",
        "title": "Hardcoded secret found",
        "severity": Severity.FIX_NOW,
        "confidence": Confidence.HIGH,
        "category": FindingCategory.SECRETS,
        "file": "app.py",
        "line": 3,
        "snippet": "AKIA************B3VC",
        "plain_explanation": "A key is in the file.",
        "what_could_happen": "Someone else can use it.",
        "fix_prompt": "In app.py near line 3, remove the hardcoded secret.",
    }
    values.update(overrides)
    return Finding(**values)


def make_report(findings=()) -> ScanReport:
    findings = tuple(findings)
    fix_now = sum(1 for item in findings if item.severity is Severity.FIX_NOW)
    return ScanReport(
        generated_at="2026-12-26T00:00:00Z",
        target=".",
        profile=ProjectProfile(root=".", languages=("python",)),
        findings=findings,
        readiness=DeployReadiness(
            state=DeployState.FIX_BEFORE_LAUNCH,
            label=DeployState.FIX_BEFORE_LAUNCH.value,
            reasons=("1 fix-now issue",),
            fix_now_count=fix_now,
        ),
        summary=ScanSummary(total=len(findings), fix_now=fix_now),
    )


def test_rich_markup_in_finding_text_renders_literally():
    finding = make_finding(
        title="[link=file:///etc/passwd]x[/link]",
        snippet="[red]not markup[/red]",
        plain_explanation="[bold]literal[/bold]",
        what_could_happen="[dim]still data[/dim]",
        fix_prompt="click [here](file:///etc/passwd)",
    )

    output = render_with(render_report, make_report([finding]))

    assert "[link=file:///etc/passwd]x[/link]" in output
    assert "[bold]literal[/bold]" in output
    assert "[red]not markup[/red]" in output
    assert "link=" in output


def test_control_bytes_and_ansi_escapes_are_removed():
    finding = make_finding(
        title="evil \x1b[31mred\x1b[0m title\x07",
        plain_explanation="bad\x1b]0;title\x07 bytes",
    )

    output = render_with(render_report, make_report([finding]))

    assert "\x1b" not in output
    assert "\x07" not in output
    assert "evil red title" in output


def test_scan_summary_matches_the_model():
    report = load_scan()

    output = render_with(render_report, report)

    assert "VibeCheck report" in output
    assert "FIX BEFORE LAUNCH" in output
    assert "5 finding" in output
    assert "2 fix-now" in output
    assert "2 fix-soon" in output
    assert "1 minor" in output
    assert "Hardcoded secret" in output
    assert "config.py:3" in output
    assert "Fix prompt" in output


def test_scanner_completeness_is_prominent():
    output = render_with(render_report, load_scan())

    assert "Scanner coverage" in output
    assert "pip-audit" in output
    assert "not installed" in output
    assert "incomplete" in output.lower()
    assert "did not run" in output.lower()


def test_empty_report_does_not_claim_the_project_is_safe():
    output = render_with(render_report, make_report())

    assert "No findings" in output
    assert "not proof the project is safe" in output


def test_empty_report_with_missing_scanner_is_explicitly_incomplete():
    report = load_scan()
    empty = ScanReport(
        profile=report.profile,
        readiness=report.readiness,
        summary=ScanSummary(scanners_missing=1, scanners_ran=5, incomplete=True),
        scanner_statuses=report.scanner_statuses,
    )

    output = render_with(render_report, empty)

    assert "No findings" in output
    assert "pip-audit" in output
    assert "not proof the project is safe" in output


def test_verify_report_renders_scorecard_and_cheating_evidence():
    output = render_with(render_verify_report, load_verify())

    assert "VibeCheck verify report" in output
    assert "CHEATED" in output
    assert "FIXED" in output
    assert "STILL_OPEN" in output
    assert "NEW" in output
    assert "1 suppression, 1 swallowed exception, 1 moved secret" in output
    assert "# nosec B105" in output
    assert "a suppression marker was added instead of fixing the issue" in output


def test_render_report_accepts_verify_reports():
    output = render_with(render_report, VerifyReport())

    assert "Verify" in output
    assert "No findings" in output


def test_verify_report_without_signals_says_so_plainly():
    output = render_with(render_verify_report, VerifyReport())

    assert "No anti-cheat signals were detected" in output
