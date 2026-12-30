"""Shared labels and document sections for scan/verify HTML reports."""

from __future__ import annotations

from typing import Final

from vibecheck.models import (
    DeployReadiness,
    DeployState,
    Finding,
    ScannerState,
    ScannerStatus,
)
from vibecheck.report._assets import base_document, escape_attr, escape_text
from vibecheck.report._html_script import HTML_STYLE, rendered_script

SEVERITY_LABEL: Final[dict[str, str]] = {
    "fix_now": "Fix now",
    "fix_soon": "Fix soon",
    "minor": "Minor",
}
SEVERITY_ORDER: Final[tuple[str, ...]] = ("fix_now", "fix_soon", "minor")

CONFIDENCE_LABEL: Final[dict[str, str]] = {
    "high": "High confidence",
    "medium": "Medium confidence",
    "low": "Low confidence",
}

CATEGORY_LABEL: Final[dict[str, str]] = {
    "secrets": "Secrets",
    "auth": "Auth",
    "supply_chain": "Supply Chain",
    "baas": "BaaS",
    "quality": "Quality",
}

STATUS_TEXT: Final[dict[str, str]] = {
    "ran": "ran",
    "missing": "not installed",
    "failed": "could not run",
    "skipped": "skipped",
    "timed_out": "timed out",
    "cached": "cached",
}

VERIFY_LABEL: Final[dict[str, str]] = {
    "CHEATED": "Cheated",
    "STILL_OPEN": "Still open",
    "NEW": "New",
    "FIXED": "Fixed",
}
VERIFY_ORDER: Final[tuple[str, ...]] = ("CHEATED", "NEW", "STILL_OPEN", "FIXED")
VERIFY_INCOMPLETE_STATUSES: Final[frozenset[str]] = frozenset(
    {"STILL_OPEN", "NEW", "CHEATED"}
)

GLOSSARY: Final[dict[str, str]] = {
    "CORS": (
        "A browser rule about which websites may call your API. Open to every origin "
        "means any site can call it using the visitor's login."
    ),
    "SQL injection": (
        "Building a database query by gluing text together, so someone can type "
        "database commands into a form and have them run."
    ),
    "dependency": (
        "A package your project installs and relies on. Vulnerable ones are fixed by "
        "upgrading to a newer version."
    ),
    "shell command": (
        "A command handed to the operating system. If any part of it comes from a user, "
        "that user can run their own commands."
    ),
    "TLS": "The encryption behind https. Turning verification off means the connection can be read.",
    "hardcoded": "Typed directly into the code instead of being kept in a setting or a secret store.",
    "debug mode": (
        "A development setting that shows internal detail and error pages. It should be "
        "off for anything real people use."
    ),
    "innerHTML": "The property that renders text as HTML, so anything a user typed becomes markup.",
    "eval": "A function that runs whatever text it is given as code.",
}


def _escape(value: object) -> str:
    return escape_text(value)


def _attr(value: object) -> str:
    return escape_attr(value)


def _severity_label(value: str) -> str:
    return SEVERITY_LABEL.get(value, value)


def _confidence_label(value: str) -> str:
    return CONFIDENCE_LABEL.get(value, value)


def _category_label(value: str) -> str:
    return CATEGORY_LABEL.get(value, value)


def _status_text(value: str) -> str:
    return STATUS_TEXT.get(value, value)


def _location(finding: Finding) -> str:
    if finding.file:
        if finding.line is None:
            return finding.file
        if finding.end_line is not None and finding.end_line != finding.line:
            return f"{finding.file}:{finding.line}-{finding.end_line}"
        return f"{finding.file}:{finding.line}"
    return "unknown location"


def _glossary_entries(findings: list[Finding]) -> list[tuple[str, str]]:
    haystack = " ".join(
        f"{finding.title} {finding.plain_explanation} "
        f"{finding.what_could_happen} {finding.rule}"
        for finding in findings
    ).lower()
    return [
        (term, text)
        for term, text in sorted(GLOSSARY.items())
        if term.lower() in haystack
    ]


def _readiness_banner(readiness: DeployReadiness) -> str:
    css = {
        DeployState.READY_TO_SHIP: "ready",
        DeployState.FIX_BEFORE_LAUNCH: "caution",
        DeployState.DO_NOT_DEPLOY: "danger",
    }.get(readiness.state, "caution")
    label = readiness.label or readiness.state.value
    parts = [
        (
            f'<section class="banner banner--{css}" '
            f'data-state="{_attr(readiness.state.value)}" '
            'role="status" aria-live="polite">'
        ),
        f'<p class="banner-label">{_escape(label)}</p>',
    ]
    if readiness.reasons:
        parts.append('<ul class="banner-reasons">')
        parts.extend(f"<li>{_escape(reason)}</li>" for reason in readiness.reasons)
        parts.append("</ul>")
    if readiness.incomplete:
        parts.append(
            '<p class="banner-note">This scan is incomplete: one or more requested '
            "scanners did not run, so this report cannot say what they would have "
            "found.</p>"
        )
    parts.append("</section>")
    return "\n".join(parts)


def _scanner_section(statuses: tuple[ScannerStatus, ...]) -> str:
    if not statuses:
        return ""
    parts = [
        '<section class="card coverage" aria-label="Scanner coverage">',
        "<h2>Scanner coverage</h2>",
        (
            '<div class="table-wrap">'
            "<table><thead><tr><th>Scanner</th><th>Status</th><th>Findings</th>"
            "<th>Version</th><th>Note</th></tr></thead><tbody>"
        ),
    ]
    incomplete: list[tuple[str, str, str]] = []
    for status in statuses:
        state_value = status.status.value
        label = _status_text(state_value)
        reason = status.reason or ""
        version = status.version or ""
        parts.append(
            f'<tr><td class="mono">{_escape(status.name)}</td>'
            f'<td><span class="status status--{_attr(state_value)}">{_escape(label)}</span></td>'
            f"<td>{status.findings_count}</td>"
            f'<td class="mono">{_escape(version)}</td>'
            f"<td>{_escape(reason)}</td></tr>"
        )
        if status.status not in {ScannerState.RAN, ScannerState.CACHED}:
            verb = "timed out" if state_value == "timed_out" else "did not run"
            incomplete.append((status.name, verb, reason))
    parts.append("</tbody></table></div>")
    if incomplete:
        parts.append('<div class="incomplete-note"><p>These scanners did not run:</p><ul>')
        for name, verb, reason in incomplete:
            suffix = f": {_escape(reason)}" if reason else ""
            parts.append(f"<li><strong>{_escape(name)} {verb}</strong>{suffix}</li>")
        parts.append("</ul></div>")
    parts.append("</section>")
    return "\n".join(parts)


def _empty_state() -> str:
    return (
        '<div class="card empty">'
        "<h2>Nothing to fix</h2>"
        "<p>The checks that ran found nothing to report. That is not proof the project "
        "is safe: it only means these checks did not catch anything.</p>"
        "</div>"
    )


def _theme_header(title: str, subtitle: str) -> str:
    return (
        '<header class="hero">'
        "<div>"
        f"<h1>{_escape(title)}</h1>"
        f'<p class="sub">{subtitle}</p>'
        "</div>"
        '<button type="button" id="theme-toggle" data-theme-toggle '
        'aria-pressed="false">Dark mode</button>'
        "</header>"
    )


def _document(title: str, body: list[str]) -> str:
    wrapped = '<div class="wrap">\n' + "\n".join(body) + "\n</div>"
    return base_document(
        title=title,
        body=wrapped,
        extra_css=HTML_STYLE,
        scripts=(rendered_script(),),
        skip_href="#findings",
        skip_label="Skip to findings",
    )
