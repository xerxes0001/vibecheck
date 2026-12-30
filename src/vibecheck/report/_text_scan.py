"""Scan-report terminal rendering."""

from __future__ import annotations

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from vibecheck.models import Finding, ScanReport
from vibecheck.report._text_common import (
    _SEVERITY_LABEL,
    _SEVERITY_STYLE,
    _compose,
    _join_lines,
    _location,
    _print_readiness,
    _print_scanner_coverage,
    _safe_text,
    _styled,
)


def _print_finding(console: Console, number: int, finding: Finding) -> None:
    severity = finding.severity.value
    style = _SEVERITY_STYLE.get(severity, "white")
    title = _compose(
        (f"#{number} ", "bold"),
        (_SEVERITY_LABEL.get(severity, severity), style),
        f" · {finding.confidence.value} confidence · {finding.category.value}",
    )
    lines: list[Text] = [
        _styled(finding.title, "bold"),
        _styled(_location(finding), "bold"),
        _compose(
            ("tool: ", "dim"),
            finding.tool,
            (" · rule: ", "dim"),
            finding.rule,
            (" · confidence: ", "dim"),
            finding.confidence.value,
        ),
    ]
    if finding.snippet:
        lines.append(_compose(("Found in the file: ", "dim"), finding.snippet))
    if finding.plain_explanation and finding.plain_explanation != finding.title:
        lines.append(Text(""))
        lines.append(_safe_text(finding.plain_explanation))
    if finding.what_could_happen:
        lines.append(_compose(("What could happen: ", "dim"), finding.what_could_happen))
    if finding.fix_prompt:
        lines.append(_compose(("Fix prompt: ", "dim"), finding.fix_prompt))
    console.print(
        Panel(
            _join_lines(lines),
            title=title,
            title_align="left",
            border_style=style,
            box=box.ROUNDED,
            padding=(0, 1),
        )
    )



def _print_scan_report(console: Console, report: ScanReport) -> None:
    console.print()
    console.print(_styled("VibeCheck report", "bold"))
    console.print(_compose(("Target: ", "dim"), report.target or "."))
    if report.generated_at:
        console.print(_compose(("Generated: ", "dim"), report.generated_at))
    profile = report.profile
    if profile.languages or profile.frameworks:
        pieces: list[str] = []
        if profile.languages:
            pieces.append(f"Languages: {', '.join(profile.languages)}")
        if profile.frameworks:
            pieces.append(f"Frameworks: {', '.join(profile.frameworks)}")
        console.print(_compose(("Profile: ", "dim"), " · ".join(pieces)))
    console.print()

    _print_readiness(console, report)

    summary = report.summary
    console.print(
        _compose(
            (f"{summary.total} finding(s): ", "bold"),
            f"{summary.fix_now} fix-now, {summary.fix_soon} fix-soon, {summary.minor} minor",
            f" · {summary.high_confidence} high confidence",
        )
    )
    _print_scanner_coverage(console, report.scanner_statuses)

    ai = report.ai
    if ai.requested or ai.status.value != "disabled":
        console.print(
            _compose(
                ("AI review: ", "dim"),
                f"{ai.status.value} · {ai.files_considered} files considered · "
                f"{ai.token_estimate} estimated tokens",
            )
        )
        if ai.reason:
            console.print(_compose(("AI note: ", "dim"), ai.reason))

    if not report.findings:
        console.print()
        console.print(_styled("No findings from the checks that ran.", "green"))
        console.print(
            _styled(
                "That is not proof the project is safe: it only means these checks "
                "did not catch anything.",
                "dim",
            )
        )
        console.print()
        return

    console.print()
    for number, finding in enumerate(report.findings, start=1):
        _print_finding(console, number, finding)
    console.print()


