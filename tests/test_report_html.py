"""Tests for the escaped, self-contained interactive HTML report."""

from __future__ import annotations

import json
from html.parser import HTMLParser
from pathlib import Path

import pytest

from vibecheck.cli import _is_inside
from vibecheck.models import (
    Confidence,
    DeployReadiness,
    DeployState,
    Finding,
    FindingCategory,
    ProjectProfile,
    ScannerKind,
    ScannerState,
    ScannerStatus,
    ScanReport,
    ScanSummary,
    Severity,
    VerifyReport,
    scan_report_from_dict,
    verify_report_from_dict,
)
from vibecheck.report import render_html

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "report"


def make_finding(**overrides):
    base = {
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
    base.update(overrides)
    return Finding(**base)


def make_report(findings=(), *, readiness=None, summary=None, scanners=(), target="."):
    findings = tuple(findings)
    fix_now = sum(1 for item in findings if item.severity is Severity.FIX_NOW)
    fix_soon = sum(1 for item in findings if item.severity is Severity.FIX_SOON)
    minor = sum(1 for item in findings if item.severity is Severity.MINOR)
    return ScanReport(
        generated_at="2026-12-26T00:00:00Z",
        target=target,
        profile=ProjectProfile(
            root=".",
            languages=("python",),
            package_files=("requirements.txt",),
        ),
        findings=findings,
        scanner_statuses=tuple(scanners),
        readiness=readiness
        or DeployReadiness(
            state=DeployState.FIX_BEFORE_LAUNCH,
            label=DeployState.FIX_BEFORE_LAUNCH.value,
            reasons=("1 fix-now issue",),
            fix_now_count=fix_now,
            fix_soon_count=fix_soon,
        ),
        summary=summary
        or ScanSummary(total=len(findings), fix_now=fix_now, fix_soon=fix_soon, minor=minor),
    )


def load_scan_fixture() -> ScanReport:
    payload = json.loads((FIXTURES / "scan-report.json").read_text(encoding="utf-8"))
    return scan_report_from_dict(payload)


def load_hostile_fixture() -> ScanReport:
    payload = json.loads((FIXTURES / "hostile-scan-report.json").read_text(encoding="utf-8"))
    return scan_report_from_dict(payload)


def load_verify_fixture() -> VerifyReport:
    payload = json.loads((FIXTURES / "verify-report.json").read_text(encoding="utf-8"))
    return verify_report_from_dict(payload)


class _TagCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[str] = []

    def handle_starttag(self, tag, attrs) -> None:
        self.tags.append(tag)


def test_scanned_content_is_escaped():
    finding = make_finding(
        title="<script>alert('xss')</script>",
        plain_explanation="Text from the project: <img src=x onerror=alert(1)>",
    )

    page = render_html(make_report([finding], target="<b>project</b>"))

    assert "<script>alert" not in page
    assert "&lt;script&gt;alert" in page
    assert "<img src=x" not in page
    assert "&lt;img src=x" in page
    assert "<b>project</b>" not in page


def test_each_finding_has_a_copy_button_and_hidden_fix_prompt():
    page = render_html(make_report([make_finding()]))

    assert "Copy fix prompt" in page
    assert 'data-copy-target="fix-1"' in page
    assert 'id="fix-1"' in page
    assert 'class="hidden-fix"' in page
    assert "In app.py near line 3, remove the hardcoded secret." in page
    assert "Copy All Fix-Now Prompt" in page


def test_findings_are_grouped_by_how_soon_to_fix():
    findings = [
        make_finding(severity=Severity.FIX_NOW, title="Leaked key"),
        make_finding(severity=Severity.FIX_SOON, title="Swallowed error", rule="E722", file="b.py"),
        make_finding(severity=Severity.MINOR, title="Unused variable", rule="F841", file="c.py"),
    ]

    page = render_html(make_report(findings))

    assert "Fix now (1)" in page
    assert "Fix soon (1)" in page
    assert "Minor (1)" in page


def test_checks_that_did_not_run_are_named():
    page = render_html(
        make_report(
            [make_finding()],
            scanners=[
                ScannerStatus(name="ruff", kind=ScannerKind.EXTERNAL, status=ScannerState.RAN),
                ScannerStatus(
                    name="pip-audit",
                    kind=ScannerKind.EXTERNAL,
                    status=ScannerState.SKIPPED,
                    reason="no requirements.txt",
                ),
            ],
        )
    )

    assert "no requirements.txt" in page
    assert "pip-audit did not run" in page


def test_empty_report_does_not_claim_the_project_is_safe():
    page = render_html(
        make_report(
            [],
            scanners=[
                ScannerStatus(name="ruff", kind=ScannerKind.EXTERNAL, status=ScannerState.RAN)
            ],
        )
    )

    assert "Nothing to fix" in page
    assert "not proof the project is safe" in page


def test_glossary_explains_terms_that_appear():
    finding = make_finding(what_could_happen="CORS is open to every origin.")

    page = render_html(make_report([finding]))

    assert "Words in this report" in page
    assert "CORS" in page
    assert "SQL injection" not in page


def test_report_path_inside_scanned_folder_is_detected(tmp_path):
    scanned = tmp_path / "project"
    scanned.mkdir()

    assert _is_inside(scanned / "vibecheck-report.html", scanned) is True
    assert _is_inside(tmp_path / "vibecheck-report.html", scanned) is False


@pytest.mark.parametrize(
    ("state", "label"),
    [
        (DeployState.READY_TO_SHIP, "READY TO SHIP"),
        (DeployState.FIX_BEFORE_LAUNCH, "FIX BEFORE LAUNCH"),
        (DeployState.DO_NOT_DEPLOY, "DO NOT DEPLOY — CRITICAL LEAKS"),
    ],
)
def test_readiness_banner_shows_each_deploy_state(state, label):
    report = make_report(
        [],
        readiness=DeployReadiness(state=state, label=label, reasons=(f"because of {label}",)),
    )

    page = render_html(report)

    assert label in page
    assert f'data-state="{state.value}"' in page
    assert 'class="banner' in page
    assert f"because of {label}" in page


def test_readiness_banner_explains_an_incomplete_scan():
    report = make_report(
        [],
        readiness=DeployReadiness(
            state=DeployState.FIX_BEFORE_LAUNCH,
            label=DeployState.FIX_BEFORE_LAUNCH.value,
            reasons=("1 scanner did not run",),
            incomplete=True,
        ),
    )

    page = render_html(report)

    assert "incomplete" in page.lower()


def test_interactive_controls_are_present():
    page = render_html(load_scan_fixture())

    for marker in (
        'data-filter-group="severity"',
        'data-filter-group="confidence"',
        'data-filter-group="category"',
        'id="search"',
        'data-view="priority"',
        'data-view="file"',
        'id="copy-all"',
        'id="theme-toggle"',
        'id="all-fix-now"',
        'aria-live="polite"',
    ):
        assert marker in page

    for value in ("secrets", "auth", "supply_chain", "baas", "quality"):
        assert f'data-filter-value="{value}"' in page
    for value in ("fix_now", "fix_soon", "minor"):
        assert f'data-filter-value="{value}"' in page
    for value in ("high", "medium", "low"):
        assert f'data-filter-value="{value}"' in page


def test_report_is_self_contained_with_a_strict_content_security_policy():
    page = render_html(load_scan_fixture())

    assert "http://" not in page
    assert "https://" not in page
    assert "<link" not in page.lower()
    assert "<script src" not in page.lower()
    assert "@import" not in page
    assert "<iframe" not in page.lower()
    assert 'http-equiv="Content-Security-Policy"' in page
    assert "default-src 'none'" in page
    assert "connect-src 'none'" in page
    assert page.count("<script") == 1
    assert page.count("<style") == 1


def test_hostile_scan_report_is_escaped_everywhere():
    page = render_html(load_hostile_fixture())

    for raw in (
        "<script>alert(1)</script>",
        "<script>alert('title')</script>",
        "<img src=x onerror=alert(1)>",
        "</script><script>",
        "\u2028",
        "\u2029",
        "\x1b[31m",
    ):
        assert raw not in page

    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "&lt;img src=x onerror=alert(1)&gt;" in page
    assert "&#8232;" in page
    assert "&#8233;" in page
    assert page.count("</script>") == 1

    parser = _TagCollector()
    parser.feed(page)
    assert parser.tags.count("script") == 1
    assert "img" not in parser.tags
    assert "iframe" not in parser.tags


def test_cards_expose_filter_and_grouping_metadata():
    page = render_html(load_scan_fixture())

    assert 'data-severity="fix_now"' in page
    assert 'data-confidence="high"' in page
    assert 'data-category="supply_chain"' in page
    assert 'data-file="config.py"' in page
    assert 'data-priority="fix_now"' in page


def test_copy_all_fix_now_prompt_excludes_minor_findings():
    page = render_html(
        make_report(
            [
                make_finding(fix_prompt="PATCH THE LEAK NOW"),
                make_finding(
                    severity=Severity.MINOR,
                    title="Tidy up",
                    file="z.py",
                    fix_prompt="PATCH THE TIDY ITEM",
                ),
            ]
        )
    )

    all_prompt = page.split('id="all-fix-now"', 1)[1].split("</pre>", 1)[0]
    assert "PATCH THE LEAK NOW" in all_prompt
    assert "PATCH THE TIDY ITEM" not in all_prompt


def test_report_never_uses_inner_html_or_inline_handlers():
    page = render_html(load_scan_fixture())

    assert "innerHTML" not in page
    assert "onclick=" not in page
    assert "onerror=" not in page


def test_theme_toggle_and_css_variables_are_present():
    page = render_html(load_scan_fixture())

    assert 'id="theme-toggle"' in page
    assert "--bg:" in page
    assert "--text:" in page
    assert 'html[data-theme="dark"]' in page
    assert "prefers-color-scheme: dark" in page
    assert "localStorage" in page


def test_verify_report_renders_scorecard_and_anti_cheat_section():
    page = render_html(load_verify_fixture())

    assert "Verify scorecard" in page
    assert "Anti-cheat and diff signals" in page
    assert "CHEATED" in page
    assert "FIXED" in page
    assert "STILL_OPEN" in page
    assert "1 suppression, 1 swallowed exception, 1 moved secret" in page
    assert "# nosec B105" in page
    assert "a suppression marker was added instead of fixing the issue" in page


def test_verify_report_without_signals_says_so_plainly():
    page = render_html(VerifyReport())

    assert "No anti-cheat signals were detected" in page


def test_scan_fixture_renders_profile_and_scanner_coverage():
    page = render_html(load_scan_fixture())

    assert "python" in page
    assert "flask" in page
    assert "pip-audit did not run" in page
    assert "0.8.6" in page
    assert "FIX BEFORE LAUNCH" in page


def test_tables_wrap_for_narrow_screens():
    page = render_html(load_scan_fixture())

    assert page.count('<div class="table-wrap">') == page.count("</tbody></table></div>")
    assert page.count('<div class="table-wrap">') >= 1
    assert "overflow-x: auto" in page
