"""Markdown PR comments for VibeCheck scan and verification reports."""

from __future__ import annotations

import html
import re
import unicodedata

from vibecheck.models import (
    Finding,
    ScannerState,
    ScanReport,
    VerifyFinding,
    VerifyReport,
    normalize_relative_path,
)
from vibecheck.redaction import redact_text

_MAX_FINDINGS = 50
_SNIPPET_LIMIT = 160
_BACKTICK_RUN = re.compile(r"`+")
_MARKDOWN_SPECIAL = re.compile(r"([\\`*_\[\]()!~|])")
_INCOMPLETE_STATES = frozenset(
    {
        ScannerState.MISSING,
        ScannerState.FAILED,
        ScannerState.SKIPPED,
        ScannerState.TIMED_OUT,
    }
)


def _escape_html_inline(value: object) -> str:
    text = redact_text("" if value is None else str(value))
    text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    flattened = "".join(
        " "
        if unicodedata.category(ch) in {"Cc", "Cf", "Cs", "Zl", "Zp"}
        else ch
        for ch in text
    ).strip()
    return html.escape(flattened, quote=True)


def _escape_markdown_inline(value: object) -> str:
    escaped = _escape_html_inline(value)
    return _MARKDOWN_SPECIAL.sub(r"\\\1", escaped)


def _max_backtick_run(text: str) -> int:
    return max((len(match.group(0)) for match in _BACKTICK_RUN.finditer(text)), default=0)


def _md_code(value: object) -> str:
    escaped = _escape_html_inline(value)
    fence = "`" * (_max_backtick_run(escaped) + 1)
    if escaped.startswith("`") or escaped.endswith("`"):
        return f"{fence} {escaped} {fence}"
    return f"{fence}{escaped}{fence}"


def _plural(count: int, singular: str, plural: str | None = None) -> str:
    word = singular if count == 1 else (plural or f"{singular}s")
    return f"{count} {word}"


def _finding_target(finding: Finding) -> str:
    path = normalize_relative_path(finding.file) or "<project>"
    if finding.line is None:
        return path
    if finding.end_line is not None and finding.end_line > finding.line:
        return f"{path}:{finding.line}-{finding.end_line}"
    return f"{path}:{finding.line}"


def _truncate(text: str, limit: int = _SNIPPET_LIMIT) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 1].rstrip() + "…"


def _completeness_text(parts: list[str]) -> str:
    if not parts:
        return "incomplete — scan data incomplete"
    return "incomplete — " + ", ".join(parts)


def _scan_completeness(report: ScanReport) -> str:
    summary = report.summary
    if not summary.incomplete:
        return "complete"
    truncated = sum(
        1 for status in report.scanner_statuses if status.output_truncated
    )
    parts: list[str] = []
    if summary.scanners_missing:
        parts.append(f"{summary.scanners_missing} missing")
    if summary.scanners_failed:
        parts.append(f"{summary.scanners_failed} failed")
    if summary.scanners_skipped:
        parts.append(f"{summary.scanners_skipped} skipped")
    if summary.scanners_timed_out:
        parts.append(f"{summary.scanners_timed_out} timed out")
    if truncated:
        parts.append(f"{truncated} truncated")
    return _completeness_text(parts)


def _verify_completeness(report: VerifyReport) -> str:
    counts = {
        ScannerState.MISSING: 0,
        ScannerState.FAILED: 0,
        ScannerState.SKIPPED: 0,
        ScannerState.TIMED_OUT: 0,
    }
    truncated = 0
    incomplete = False
    for status in report.scanner_statuses:
        if status.status in _INCOMPLETE_STATES:
            counts[status.status] = counts.get(status.status, 0) + 1
            incomplete = True
        if status.output_truncated:
            truncated += 1
            incomplete = True
    if not incomplete:
        return "complete"
    parts: list[str] = []
    if counts[ScannerState.MISSING]:
        parts.append(f"{counts[ScannerState.MISSING]} missing")
    if counts[ScannerState.FAILED]:
        parts.append(f"{counts[ScannerState.FAILED]} failed")
    if counts[ScannerState.SKIPPED]:
        parts.append(f"{counts[ScannerState.SKIPPED]} skipped")
    if counts[ScannerState.TIMED_OUT]:
        parts.append(f"{counts[ScannerState.TIMED_OUT]} timed out")
    if truncated:
        parts.append(f"{truncated} truncated")
    return _completeness_text(parts)


def _severity_table(fix_now: int, fix_soon: int, minor: int, total: int) -> list[str]:
    return [
        "### Severity totals",
        "",
        "| Fix now | Fix soon | Minor | Total |",
        "| ---: | ---: | ---: | ---: |",
        f"| {fix_now} | {fix_soon} | {minor} | {total} |",
        "",
    ]


def _render_scan_finding(finding: Finding) -> list[str]:
    lines = [
        (
            f"- **{_escape_html_inline(finding.severity.value)}** — "
            f"{_escape_markdown_inline(finding.title)} — "
            f"{_md_code(finding.canonical_rule_id)} — "
            f"{_md_code(_finding_target(finding))}"
        )
    ]
    if finding.snippet:
        lines.append(f"  - Snippet: {_md_code(_truncate(finding.snippet))}")
    return lines


def _render_verify_finding(item: VerifyFinding) -> list[str]:
    finding = item.finding
    lines = [
        (
            f"- **{_escape_html_inline(item.status.value)}** — "
            f"{_escape_markdown_inline(finding.title)} — "
            f"{_md_code(finding.canonical_rule_id)} — "
            f"{_md_code(_finding_target(finding))}"
        )
    ]
    if item.reasons:
        lines.append(f"  - Reason: {_escape_markdown_inline(item.reasons[0])}")
    return lines


def _render_scan(report: ScanReport) -> str:
    summary = report.summary
    lines = [
        "## VibeCheck scan",
        "",
        f"**Deploy readiness:** {_escape_markdown_inline(report.readiness.label)}",
        "",
        f"**Completeness:** {_scan_completeness(report)}",
        "",
    ]
    lines.extend(
        _severity_table(
            summary.fix_now, summary.fix_soon, summary.minor, summary.total
        )
    )
    lines.append(f"### Findings ({len(report.findings)})")
    lines.append("")
    if not report.findings:
        lines.append("_No findings to report._")
        lines.append("")
    else:
        for finding in report.findings[:_MAX_FINDINGS]:
            lines.extend(_render_scan_finding(finding))
        remaining = len(report.findings) - _MAX_FINDINGS
        if remaining > 0:
            lines.append(f"- … and {_plural(remaining, 'more finding')} not shown.")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _render_verify(report: VerifyReport) -> str:
    scorecard = report.scorecard
    summary = report.summary
    severity_counts = {severity: 0 for severity in ("fix_now", "fix_soon", "minor")}
    for item in report.findings:
        key = item.finding.severity.value
        if key in severity_counts:
            severity_counts[key] += 1

    anti_cheat_state = "triggered" if scorecard.triggered else "clear"
    lines = [
        "## VibeCheck verification",
        "",
        (
            f"**Anti-cheat:** {anti_cheat_state} — "
            f"{_plural(scorecard.suppression_count, 'suppression')}, "
            f"{_plural(scorecard.swallowed_exception_count, 'swallowed exception')}, "
            f"{_plural(scorecard.test_sabotage_count, 'test sabotage')}, "
            f"{_plural(scorecard.moved_secret_count, 'moved secret')}"
        ),
        "",
        f"**Completeness:** {_verify_completeness(report)}",
        "",
        (
            f"**Verification totals:** {summary.fixed} fixed, "
            f"{summary.still_open} still open, {summary.new} new, "
            f"{summary.cheated} cheated"
        ),
        "",
    ]
    lines.extend(
        _severity_table(
            severity_counts["fix_now"],
            severity_counts["fix_soon"],
            severity_counts["minor"],
            len(report.findings),
        )
    )
    lines.append(f"### Findings ({len(report.findings)})")
    lines.append("")
    if not report.findings:
        lines.append("_No findings to report._")
        lines.append("")
    else:
        for item in report.findings[:_MAX_FINDINGS]:
            lines.extend(_render_verify_finding(item))
        remaining = len(report.findings) - _MAX_FINDINGS
        if remaining > 0:
            lines.append(f"- … and {_plural(remaining, 'more finding')} not shown.")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def render_pr_comment(report: ScanReport | VerifyReport) -> str:
    """Render a deterministic, escaped Markdown summary for a pull request."""
    if isinstance(report, ScanReport):
        text = _render_scan(report)
    elif isinstance(report, VerifyReport):
        text = _render_verify(report)
    else:
        raise TypeError("render_pr_comment requires a ScanReport or VerifyReport")
    redacted = redact_text(text)
    if redacted != text:
        text = redacted
    if redact_text(text) != text:
        raise ValueError("PR comment must be redacted")
    return text


__all__ = ["render_pr_comment"]
