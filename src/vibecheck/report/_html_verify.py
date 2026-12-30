"""Verify-report composition for the self-contained HTML report."""

from __future__ import annotations

from vibecheck.models import VerifyReport
from vibecheck.report._html_scan import (
    _all_fix_now_prompt,
    _controls_section,
    _finding_card,
    _grouped_findings,
)
from vibecheck.report._html_sections import (
    VERIFY_INCOMPLETE_STATUSES,
    VERIFY_LABEL,
    VERIFY_ORDER,
    _document,
    _empty_state,
    _escape,
    _scanner_section,
    _theme_header,
)


def _verify_tiles(report: VerifyReport) -> str:
    tiles = (
        ("cheated", report.summary.cheated, "Cheated", "Fixes hidden instead of made"),
        ("still_open", report.summary.still_open, "Still open", "Previous findings still present"),
        ("new", report.summary.new, "New", "Not present in the baseline"),
        ("fixed", report.summary.fixed, "Fixed", "Gone from the current tree"),
    )
    parts = [
        '<section class="card scorecard" aria-label="Verify scorecard">',
        "<h2>Verify scorecard</h2>",
        '<div class="tiles">',
    ]
    for key, count, label, blurb in tiles:
        parts.append(
            f'<div class="tile tile--{key}">'
            f'<div class="n">{count}</div>'
            f'<div class="k">{_escape(label)}</div>'
            f'<div class="d">{_escape(blurb)}</div>'
            "</div>"
        )
    parts.extend(["</div>", "</section>"])
    return "\n".join(parts)


def _anticheat_section(report: VerifyReport) -> str:
    scorecard = report.scorecard
    parts = [
        '<section class="card anticheat" aria-label="Anti-cheat and diff signals">',
        "<h2>Anti-cheat and diff signals</h2>",
    ]
    if scorecard.triggered:
        parts.append(
            f"<p>{_escape(scorecard.summary or 'Anti-cheat signals were detected.')}</p>"
        )
        parts.append(
            '<div class="table-wrap">'
            "<table><thead><tr><th>Signal</th><th>Count</th></tr></thead><tbody>"
            f"<tr><td>Suppression markers</td><td>{scorecard.suppression_count}</td></tr>"
            f"<tr><td>Swallowed exceptions</td>"
            f"<td>{scorecard.swallowed_exception_count}</td></tr>"
            f"<tr><td>Test sabotage</td><td>{scorecard.test_sabotage_count}</td></tr>"
            f"<tr><td>Moved secrets</td><td>{scorecard.moved_secret_count}</td></tr>"
            "</tbody></table></div>"
        )
    else:
        parts.append("<p>No anti-cheat signals were detected.</p>")
    parts.append("</section>")
    return "\n".join(parts)


def render_verify_html(report: VerifyReport) -> str:
    subtitle_parts = [
        f'Verified <span class="mono">{_escape(report.target or ".")}</span>'
    ]
    if report.baseline_source:
        subtitle_parts.append(f"Baseline: {_escape(report.baseline_source)}")
    if report.git_base:
        subtitle_parts.append(f"Git base: {_escape(report.git_base)}")
    if report.generated_at:
        subtitle_parts.append(_escape(report.generated_at))
    subtitle = " · ".join(subtitle_parts)

    body: list[str] = [_theme_header("VibeCheck verify report", subtitle)]
    body.append(_verify_tiles(report))
    body.append(_anticheat_section(report))
    coverage = _scanner_section(report.scanner_statuses)
    if coverage:
        body.append(coverage)

    verify_findings = list(report.findings)
    if verify_findings:
        body.append(_controls_section())
        cards: list[tuple[str, str, str]] = []
        number = 0
        for status in VERIFY_ORDER:
            for verify_finding in verify_findings:
                if verify_finding.status.value != status:
                    continue
                number += 1
                cards.append(
                    (
                        status,
                        VERIFY_LABEL.get(status, status),
                        _finding_card(
                            verify_finding.finding, number, verify=verify_finding
                        ),
                    )
                )
        body.append('<main id="findings">')
        body.append(
            '<p id="no-matches" class="card empty" hidden>'
            "No findings match these filters.</p>"
        )
        body.append(_grouped_findings(cards))
        body.append("</main>")
        prompts = [
            item.finding.fix_prompt
            for item in verify_findings
            if item.status.value in VERIFY_INCOMPLETE_STATUSES
        ]
        body.append(
            f'<pre id="all-fix-now" class="hidden-fix">'
            f"{_escape(_all_fix_now_prompt(prompts))}</pre>"
        )
    else:
        body.append('<main id="findings">')
        body.append(_empty_state())
        body.append("</main>")

    body.append(
        "<footer><p>Verification compares the current tree with a baseline and looks "
        "for fixes that hide a problem instead of solving it.</p></footer>"
    )
    body.append(
        '<p id="copy-status" class="sr-only" role="status" aria-live="polite"></p>'
    )
    return _document("VibeCheck verify report", body)
