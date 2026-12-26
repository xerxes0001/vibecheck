"""Rich-based terminal report renderer."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from vibecheck.models import Finding, Severity

SEVERITY_ORDER = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
)

_SEVERITY_STYLE: dict[Severity, str] = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


def _location(finding: Finding) -> str:
    if finding.file and finding.line is not None:
        return f"{finding.file}:{finding.line}"
    if finding.file:
        return finding.file
    return "unknown location"


_STATUS_LABEL: dict[str, str] = {
    "ran": "ran",
    "missing": "not installed",
    "failed": "could not run",
    "skipped": "skipped",
}


def _render_checks(checks: Sequence[tuple[str, str, str]], console: Console) -> None:
    """Say which checks ran and which did not, so a quiet result is honest."""
    parts = []
    for name, status, reason in checks:
        label = _STATUS_LABEL.get(status, status)
        if status == "ran":
            parts.append(f"[dim]{name}:[/dim] {label}")
            continue
        text = f"[dim]{name}:[/dim] [yellow]{label}[/yellow]"
        if reason:
            text += f" [dim]({reason})[/dim]"
        parts.append(text)
    console.print("  ".join(parts))


def render_report(
    findings: Sequence[Finding],
    *,
    console: Console | None = None,
    root: str | Path | None = None,
    detected: dict[str, list[str]] | None = None,
    checks: Sequence[tuple[str, str, str]] | None = None,
) -> None:
    """Print a header, severity counts, and one block per finding."""
    console = console or Console()
    findings = list(findings)

    header_lines = ["[bold]VibeCheck report[/bold]"]
    if root is not None:
        header_lines.append(f"[dim]Scanned:[/dim] {root}")
    if detected is not None:
        languages = ", ".join(detected.get("languages") or []) or "none detected"
        frameworks = ", ".join(detected.get("frameworks") or [])
        line = f"[dim]Languages:[/dim] {languages}"
        if frameworks:
            line += f"  [dim]Frameworks:[/dim] {frameworks}"
        header_lines.append(line)

    console.print()
    console.print(
        Panel.fit(
            "\n".join(header_lines),
            border_style="cyan",
            box=box.ROUNDED,
        )
    )

    counts = {severity: 0 for severity in SEVERITY_ORDER}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1

    table = Table(box=box.SIMPLE, show_header=True, header_style="bold", pad_edge=False)
    table.add_column("Severity")
    table.add_column("Count", justify="right")
    for severity in SEVERITY_ORDER:
        style = _SEVERITY_STYLE[severity]
        table.add_row(f"[{style}]{severity.value}[/{style}]", str(counts[severity]))
    console.print(table)

    if checks is not None:
        _render_checks(checks, console)

    incomplete = [name for name, status, _ in (checks or []) if status != "ran"]

    if not findings:
        if incomplete:
            console.print(
                "[green]No findings from the checks that ran.[/green] "
                f"[yellow]These did not run: {', '.join(incomplete)}.[/yellow]"
            )
        else:
            console.print("[green]No findings. Nice work![/green]")
        console.print()
        return

    for number, finding in enumerate(findings, start=1):
        style = _SEVERITY_STYLE.get(finding.severity, "white")
        badge = f"[{style}]{finding.severity.value.upper()}[/{style}]"
        title = f"{badge} #{number}"
        body_lines = [
            f"[bold]{finding.title}[/bold]",
            f"[bold]{_location(finding)}[/bold]",
            (
                f"[dim]tool:[/dim] {finding.tool}   [dim]rule:[/dim] {finding.rule}"
                f"   [dim]confidence:[/dim] {finding.confidence.value}"
            ),
        ]
        if finding.plain_explanation and finding.plain_explanation != finding.title:
            body_lines.append("")
            body_lines.append(finding.plain_explanation)
        if finding.what_could_happen:
            body_lines.append(f"[dim]What could happen:[/dim] {finding.what_could_happen}")
        console.print(
            Panel(
                "\n".join(body_lines),
                title=title,
                title_align="left",
                border_style=style,
                box=box.ROUNDED,
                padding=(0, 1),
            )
        )

    console.print()
