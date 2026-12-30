"""Markup-safe Rich terminal renderers for scan and verify reports."""

from __future__ import annotations

from rich.console import Console

from vibecheck.models import ScanReport, VerifyReport
from vibecheck.redaction import redact_scan_report, redact_verify_report
from vibecheck.report._text_scan import _print_scan_report
from vibecheck.report._text_verify import _print_verify_report


def render_report(
    report: ScanReport | VerifyReport, *, console: Console | None = None
) -> None:
    """Print a scan or verify report safely to *console*."""
    if isinstance(report, VerifyReport):
        render_verify_report(redact_verify_report(report), console=console)
        return
    if not isinstance(report, ScanReport):
        raise TypeError("render_report expects a ScanReport or VerifyReport")
    if console is None:
        console = Console(highlight=False, markup=False)
    _print_scan_report(console, redact_scan_report(report))


def render_verify_report(
    report: VerifyReport, *, console: Console | None = None
) -> None:
    """Print a verify report safely to *console*."""
    if not isinstance(report, VerifyReport):
        raise TypeError("render_verify_report expects a VerifyReport")
    if console is None:
        console = Console(highlight=False, markup=False)
    _print_verify_report(console, redact_verify_report(report))


__all__ = ["render_report", "render_verify_report"]
