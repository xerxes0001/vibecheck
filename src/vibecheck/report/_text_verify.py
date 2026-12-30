"""Verify-report terminal rendering."""

from __future__ import annotations

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from vibecheck.models import VerifyFinding, VerifyReport
from vibecheck.report._text_common import (
    _SEVERITY_STYLE,
    _compose,
    _join_lines,
    _location,
    _print_scanner_coverage,
    _safe_text,
    _styled,
)


def _print_verify_finding(console: Console, number: int, verify: VerifyFinding) -> None:
    finding = verify.finding
    severity = finding.severity.value
    style = _SEVERITY_STYLE.get(severity, "white")
    title = _compose(
        (f"#{number} ", "bold"),
        (verify.status.value, style),
        f" · {finding.title}",
    )
    lines: list[Text] = [
        _styled(finding.title, "bold"),
        _styled(_location(finding), "bold"),
        _compose(
            ("tool: ", "dim"),
            finding.tool,
            (" · rule: ", "dim"),
            finding.rule,
            (" · severity: ", "dim"),
            severity,
        ),
    ]
    if finding.snippet:
        lines.append(_compose(("Found in the file: ", "dim"), finding.snippet))
    if finding.plain_explanation and finding.plain_explanation != finding.title:
        lines.append(_safe_text(finding.plain_explanation))
    if finding.what_could_happen:
        lines.append(_compose(("What could happen: ", "dim"), finding.what_could_happen))
    for reason in verify.reasons:
        lines.append(_compose(("Reason: ", "dim"), reason))
    for evidence in verify.evidence:
        location = evidence.file or "unknown location"
        if evidence.file and evidence.line is not None:
            location = f"{evidence.file}:{evidence.line}"
        lines.append(
            _compose(
                ("Evidence: ", "dim"),
                f"{location} ({evidence.kind.value})",
            )
        )
        if evidence.snippet:
            lines.append(_styled(evidence.snippet, "dim"))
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



def _print_verify_report(console: Console, report: VerifyReport) -> None:
    console.print()
    console.print(_styled("VibeCheck verify report", "bold"))
    console.print(_compose(("Target: ", "dim"), report.target or "."))
    if report.baseline_source:
        console.print(_compose(("Baseline: ", "dim"), report.baseline_source))
    if report.git_base:
        console.print(_compose(("Git base: ", "dim"), report.git_base))
    if report.generated_at:
        console.print(_compose(("Generated: ", "dim"), report.generated_at))
    console.print()

    summary = report.summary
    console.print(
        _compose(
            ("Verify scorecard: ", "bold"),
            f"{summary.fixed} fixed, {summary.still_open} still open, "
            f"{summary.new} new, {summary.cheated} cheated",
        )
    )

    scorecard = report.scorecard
    if scorecard.triggered:
        lines = [
            _styled(
                scorecard.summary or "Anti-cheat signals were detected.",
                "bold",
            ),
            _compose(
                ("Suppression markers: ", "dim"),
                str(scorecard.suppression_count),
                (" · swallowed exceptions: ", "dim"),
                str(scorecard.swallowed_exception_count),
            ),
            _compose(
                ("Test sabotage: ", "dim"),
                str(scorecard.test_sabotage_count),
                (" · moved secrets: ", "dim"),
                str(scorecard.moved_secret_count),
            ),
        ]
        console.print(
            Panel(
                _join_lines(lines),
                title=Text("Anti-cheat and diff signals", style="bold red"),
                title_align="left",
                border_style="red",
                box=box.ROUNDED,
                padding=(0, 1),
            )
        )
    else:
        console.print(_styled("No anti-cheat signals were detected.", "green"))

    _print_scanner_coverage(console, report.scanner_statuses)

    if not report.findings:
        console.print()
        console.print(_styled("No findings to verify.", "green"))
        console.print()
        return

    console.print()
    for number, verify_finding in enumerate(report.findings, start=1):
        _print_verify_finding(console, number, verify_finding)
    console.print()


