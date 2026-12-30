"""Scan-report composition for the self-contained HTML report."""

from __future__ import annotations

from vibecheck.models import Finding, ScanReport, VerifyFinding
from vibecheck.report._html_sections import (
    CATEGORY_LABEL,
    SEVERITY_ORDER,
    VERIFY_LABEL,
    _attr,
    _category_label,
    _confidence_label,
    _document,
    _empty_state,
    _escape,
    _glossary_entries,
    _location,
    _readiness_banner,
    _scanner_section,
    _severity_label,
    _theme_header,
)


def _summary_tiles(report: ScanReport) -> str:
    tiles = (
        ("fix_now", report.summary.fix_now, "Fix now", "Leaked keys, holes, or broken code"),
        ("fix_soon", report.summary.fix_soon, "Fix soon", "Likely crashes and risky packages"),
        ("minor", report.summary.minor, "Minor", "Leftovers and tidiness"),
    )
    parts = ['<section class="tiles" aria-label="Finding summary">']
    for key, count, label, blurb in tiles:
        parts.append(
            f'<div class="tile tile--{key}">'
            f'<div class="n">{count}</div>'
            f'<div class="k">{_escape(label)}</div>'
            f'<div class="d">{_escape(blurb)}</div>'
            "</div>"
        )
    parts.append("</section>")
    return "\n".join(parts)


def _controls_section() -> str:
    def pill_group(
        name: str, label: str, options: tuple[tuple[str, str], ...]
    ) -> str:
        buttons = [
            (
                '<button type="button" class="pill" data-filter-value="all" '
                'aria-pressed="true">All</button>'
            )
        ]
        for value, text in options:
            buttons.append(
                f'<button type="button" class="pill" data-filter-value="{_attr(value)}" '
                f'aria-pressed="false">{_escape(text)}</button>'
            )
        return (
            f'<div class="pill-group" role="group" aria-label="{_attr(label)}" '
            f'data-filter-group="{_attr(name)}">'
            f'<span class="pill-group-label">{_escape(label)}</span>'
            + "".join(buttons)
            + "</div>"
        )

    severity = pill_group(
        "severity",
        "Severity",
        (("fix_now", "Fix now"), ("fix_soon", "Fix soon"), ("minor", "Minor")),
    )
    confidence = pill_group(
        "confidence",
        "Confidence",
        (("high", "High"), ("medium", "Medium"), ("low", "Low")),
    )
    category = pill_group("category", "Category", tuple(CATEGORY_LABEL.items()))
    parts = [
        '<section class="controls" aria-label="Report filters">',
        '<div class="control-row">',
        '<label class="search-label" for="search">Search findings</label>',
        (
            '<input id="search" type="search" '
            'placeholder="Search title, file, or explanation" autocomplete="off">'
        ),
        "</div>",
        '<div class="control-row">',
        severity,
        "</div>",
        '<div class="control-row">',
        confidence,
        "</div>",
        '<div class="control-row">',
        category,
        "</div>",
        '<div class="control-row">',
        '<div class="pill-group" role="group" aria-label="View">',
        '<span class="pill-group-label">View</span>',
        (
            '<button type="button" class="pill" data-view="priority" '
            'aria-pressed="true">Priority view</button>'
        ),
        (
            '<button type="button" class="pill" data-view="file" '
            'aria-pressed="false">Grouped by file</button>'
        ),
        "</div>",
        (
            '<button type="button" id="copy-all" data-copy-target="all-fix-now">'
            "Copy All Fix-Now Prompt</button>"
        ),
        "</div>",
        (
            '<p id="result-summary" class="result-summary" role="status" '
            'aria-live="polite">Showing all findings</p>'
        ),
        "</section>",
    ]
    return "\n".join(parts)


def _finding_card(
    finding: Finding, number: int, verify: VerifyFinding | None = None
) -> str:
    severity = finding.severity.value
    confidence = finding.confidence.value
    category = finding.category.value
    if verify is not None:
        priority_key = verify.status.value
        priority_label = VERIFY_LABEL.get(priority_key, priority_key)
    else:
        priority_key = severity
        priority_label = _severity_label(severity)

    parts = [
        (
            f'<article class="card finding finding--{_attr(priority_key)}" '
            f'data-severity="{_attr(severity)}" data-confidence="{_attr(confidence)}" '
            f'data-category="{_attr(category)}" data-file="{_attr(finding.file or "")}" '
            f'data-priority="{_attr(priority_key)}" '
            f'data-priority-label="{_attr(priority_label)}" '
            f'data-finding-id="{_attr(finding.id)}">'
        ),
        '<header class="finding-head">',
        '<div class="badges">',
    ]
    if verify is not None:
        parts.append(
            f'<span class="badge badge--{_attr(priority_key)}">'
            f"{_escape(priority_key)}</span>"
        )
    parts.append(
        f'<span class="badge badge--{_attr(severity)}">'
        f"{_escape(_severity_label(severity))}</span>"
    )
    parts.append(
        f'<span class="badge">{_escape(_confidence_label(confidence))}</span>'
    )
    parts.append(f'<span class="badge">{_escape(_category_label(category))}</span>')
    parts.append("</div>")
    parts.append(f"<h3>{_escape(finding.title)}</h3>")
    location = _location(finding)
    where = f'<span class="mono">{_escape(location)}</span>'
    if finding.symbol:
        where += f' · <span class="mono">{_escape(finding.symbol)}</span>'
    where += f' <span class="finding-id">{_escape(finding.id)}</span>'
    parts.append(f'<p class="where">{where}</p>')
    parts.append("</header>")

    if finding.snippet:
        parts.append('<div class="block">')
        parts.append('<div class="label">Found in the file</div>')
        parts.append(f'<pre class="code">{_escape(finding.snippet)}</pre>')
        parts.append("</div>")
    if finding.plain_explanation and finding.plain_explanation != finding.title:
        parts.append('<div class="block">')
        parts.append('<div class="label">What is wrong</div>')
        parts.append(f"<p>{_escape(finding.plain_explanation)}</p>")
        parts.append("</div>")
    if finding.what_could_happen:
        parts.append('<div class="block">')
        parts.append('<div class="label">What could happen</div>')
        parts.append(f"<p>{_escape(finding.what_could_happen)}</p>")
        parts.append("</div>")

    if verify is not None:
        if verify.reasons:
            parts.append('<div class="block">')
            parts.append('<div class="label">Why it was classified this way</div>')
            parts.append("<ul>")
            parts.extend(f"<li>{_escape(reason)}</li>" for reason in verify.reasons)
            parts.append("</ul>")
            parts.append("</div>")
        if verify.evidence:
            parts.append('<div class="block evidence">')
            parts.append('<div class="label">Evidence</div>')
            parts.append("<ul>")
            for evidence in verify.evidence:
                evidence_location = evidence.file or "unknown location"
                if evidence.file and evidence.line is not None:
                    evidence_location = f"{evidence.file}:{evidence.line}"
                parts.append(
                    "<li>"
                    f'<span class="mono">{_escape(evidence_location)}</span> '
                    f'<span class="badge">{_escape(evidence.kind.value)}</span>'
                )
                if evidence.snippet:
                    parts.append(
                        f'<pre class="code">{_escape(evidence.snippet)}</pre>'
                    )
                parts.append("</li>")
            parts.append("</ul>")
            parts.append("</div>")

    if finding.fix_prompt.strip():
        parts.append(
            '<div class="actions">'
            f'<button type="button" class="copy-btn" data-copy-target="fix-{number}">'
            "Copy fix prompt</button>"
            "</div>"
        )
        parts.append(
            f'<pre id="fix-{number}" class="hidden-fix">'
            f"{_escape(finding.fix_prompt)}</pre>"
        )
    parts.append("</article>")
    return "\n".join(parts)


def _grouped_findings(cards: list[tuple[str, str, str]]) -> str:
    order: list[str] = []
    labels: dict[str, str] = {}
    grouped: dict[str, list[str]] = {}
    for key, label, card_html in cards:
        if key not in grouped:
            grouped[key] = []
            order.append(key)
            labels[key] = label
        grouped[key].append(card_html)
    parts: list[str] = []
    for key in order:
        parts.append(
            f'<section class="group" data-group-key="{_attr(key)}">'
            f'<h2 class="group-title">{_escape(labels[key])} '
            f"({len(grouped[key])})</h2>"
            '<div class="cards">'
        )
        parts.extend(grouped[key])
        parts.extend(["</div>", "</section>"])
    return "\n".join(parts)


def _all_fix_now_prompt(prompts: list[str]) -> str:
    unique: list[str] = []
    for prompt in prompts:
        text = prompt.strip()
        if text and text not in unique:
            unique.append(text)
    return "\n\n---\n\n".join(unique)

def render_scan_html(report: ScanReport) -> str:
    profile = report.profile
    subtitle_parts = [
        f'Scanned <span class="mono">{_escape(report.target or ".")}</span>'
    ]
    if report.generated_at:
        subtitle_parts.append(_escape(report.generated_at))
    if profile.languages:
        subtitle_parts.append(f"Languages: {_escape(', '.join(profile.languages))}")
    if profile.frameworks:
        subtitle_parts.append(f"Frameworks: {_escape(', '.join(profile.frameworks))}")
    if profile.file_count:
        subtitle_parts.append(f"{profile.file_count} files")
    subtitle = " · ".join(subtitle_parts)

    body: list[str] = [_theme_header("VibeCheck report", subtitle)]
    body.append(_readiness_banner(report.readiness))
    body.append(_summary_tiles(report))
    coverage = _scanner_section(report.scanner_statuses)
    if coverage:
        body.append(coverage)

    ai = report.ai
    if ai.requested or ai.status.value != "disabled":
        body.append(
            '<section class="card" aria-label="AI review status"><h2>AI review</h2>'
            f"<p>Status: {_escape(ai.status.value)} · Files considered: "
            f"{ai.files_considered} · Estimated tokens: {ai.token_estimate}</p>"
            + (f"<p>{_escape(ai.reason)}</p>" if ai.reason else "")
            + "</section>"
        )

    findings = list(report.findings)
    if findings:
        body.append(_controls_section())
        cards: list[tuple[str, str, str]] = []
        number = 0
        for severity in SEVERITY_ORDER:
            for finding in findings:
                if finding.severity.value != severity:
                    continue
                number += 1
                cards.append(
                    (
                        severity,
                        _severity_label(severity),
                        _finding_card(finding, number),
                    )
                )
        body.append('<main id="findings">')
        body.append(
            '<p id="no-matches" class="card empty" hidden>'
            "No findings match these filters.</p>"
        )
        body.append(_grouped_findings(cards))
        body.append("</main>")
        fix_now_prompts = [
            finding.fix_prompt
            for finding in findings
            if finding.severity.value == "fix_now"
        ]
        body.append(
            f'<pre id="all-fix-now" class="hidden-fix">'
            f"{_escape(_all_fix_now_prompt(fix_now_prompts))}</pre>"
        )
    else:
        body.append('<main id="findings">')
        body.append(_empty_state())
        body.append("</main>")

    glossary = _glossary_entries(findings)
    if glossary:
        body.append('<section class="card glossary"><h2>Words in this report</h2><ul>')
        for term, text in glossary:
            body.append(
                f"<li><strong>{_escape(term)}</strong>: {_escape(text)}</li>"
            )
        body.append("</ul></section>")

    body.append(
        "<footer><p>VibeCheck runs scanners that already exist and explains what they "
        "found. It cannot prove the project is free of problems, and it cannot tell you "
        "whether the project does what you wanted it to do.</p>"
        "<p>Nothing in this report was sent anywhere. It was written on this "
        "computer.</p></footer>"
    )
    body.append(
        '<p id="copy-status" class="sr-only" role="status" aria-live="polite"></p>'
    )
    return _document("VibeCheck report", body)
