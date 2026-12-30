"""Shared markup-safe Rich helpers for terminal reports."""

from __future__ import annotations

import re
import unicodedata

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from vibecheck.models import (
    DeployState,
    Finding,
    ScannerState,
    ScannerStatus,
    ScanReport,
)

_ANSI_ESCAPE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_OSC_ESCAPE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_CONTROL_CATEGORIES = frozenset({"Cc", "Cf"})

_SEVERITY_STYLE: dict[str, str] = {
    "fix_now": "bold red",
    "fix_soon": "yellow",
    "minor": "cyan",
}
_SEVERITY_LABEL: dict[str, str] = {
    "fix_now": "Fix now",
    "fix_soon": "Fix soon",
    "minor": "Minor",
}
_STATE_TEXT: dict[str, str] = {
    "ran": "ran",
    "missing": "not installed",
    "failed": "could not run",
    "skipped": "skipped",
    "timed_out": "timed out",
    "cached": "cached",
}
_STATE_STYLE: dict[str, str] = {
    "ran": "green",
    "missing": "yellow",
    "failed": "red",
    "skipped": "dim",
    "timed_out": "red",
    "cached": "cyan",
}
_DEPLOY_BORDER: dict[DeployState, str] = {
    DeployState.READY_TO_SHIP: "green",
    DeployState.FIX_BEFORE_LAUNCH: "yellow",
    DeployState.DO_NOT_DEPLOY: "red",
}


def _safe_text(value: object) -> Text:
    """Turn arbitrary report text into literal-safe terminal text."""
    raw = "" if value is None else str(value)
    raw = _ANSI_ESCAPE.sub("", raw)
    raw = _OSC_ESCAPE.sub("", raw)
    cleaned = "".join(
        character
        for character in raw
        if character in "\n\t" or unicodedata.category(character) not in _CONTROL_CATEGORIES
    )
    return Text(cleaned)


def _styled(value: object, style: str) -> Text:
    text = _safe_text(value)
    text.stylize(style)
    return text


def _compose(*parts: object) -> Text:
    line = Text()
    for part in parts:
        if isinstance(part, Text):
            line.append_text(part)
        elif isinstance(part, tuple):
            value, style = part
            line.append_text(_styled(value, style))
        else:
            line.append_text(_safe_text(part))
    return line


def _join_lines(lines: list[Text]) -> Text:
    body = Text()
    for index, line in enumerate(lines):
        if index:
            body.append("\n")
        body.append_text(line)
    return body


def _location(finding: Finding) -> str:
    if finding.file:
        if finding.line is None:
            return finding.file
        if finding.end_line is not None and finding.end_line != finding.line:
            return f"{finding.file}:{finding.line}-{finding.end_line}"
        return f"{finding.file}:{finding.line}"
    return "unknown location"


def _status_text(state: str) -> str:
    return _STATE_TEXT.get(state, state)


def _status_style(state: str) -> str:
    return _STATE_STYLE.get(state, "white")


def _incomplete_statuses(statuses: tuple[ScannerStatus, ...]) -> list[ScannerStatus]:
    return [item for item in statuses if item.status not in {ScannerState.RAN, ScannerState.CACHED}]


def _print_scanner_coverage(console: Console, statuses: tuple[ScannerStatus, ...]) -> None:
    if not statuses:
        return
    counts = {state: sum(1 for item in statuses if item.status is state) for state in ScannerState}
    summary = (
        f"{counts[ScannerState.RAN]} ran, {counts[ScannerState.MISSING]} missing, "
        f"{counts[ScannerState.FAILED]} failed, {counts[ScannerState.SKIPPED]} skipped, "
        f"{counts[ScannerState.TIMED_OUT]} timed out"
    )
    line = _compose(("Scanner coverage: ", "bold"), summary)
    if _incomplete_statuses(statuses):
        line.append_text(_styled(" — incomplete", "yellow bold"))
    console.print(line)

    table = Table(box=box.SIMPLE, show_header=True, header_style="bold", pad_edge=False)
    table.add_column("Scanner")
    table.add_column("Status")
    table.add_column("Findings", justify="right")
    table.add_column("Note")
    for status in statuses:
        state = status.status.value
        table.add_row(
            _safe_text(status.name),
            _styled(_status_text(state), _status_style(state)),
            _safe_text(status.findings_count),
            _safe_text(status.reason),
        )
    console.print(table)

    incomplete = _incomplete_statuses(statuses)
    if incomplete:
        details = "; ".join(
            f"{item.name} ({item.reason})" if item.reason else item.name for item in incomplete
        )
        console.print(
            _compose(
                ("Incomplete scan: these scanners did not run: ", "yellow"),
                details,
            )
        )


def _print_readiness(console: Console, report: ScanReport) -> None:
    readiness = report.readiness
    body_lines: list[Text] = [_styled(readiness.label or readiness.state.value, "bold")]
    body_lines.extend(_safe_text(reason) for reason in readiness.reasons)
    if readiness.incomplete:
        body_lines.append(
            _styled(
                "This scan is incomplete: one or more requested scanners did not run.",
                "yellow",
            )
        )
    console.print(
        Panel(
            _join_lines(body_lines),
            title=Text("Deploy readiness", style="bold"),
            title_align="left",
            border_style=_DEPLOY_BORDER.get(readiness.state, "yellow"),
            box=box.ROUNDED,
            padding=(0, 1),
        )
    )


