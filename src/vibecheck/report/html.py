"""Self-contained, escaped, interactive HTML report."""

from __future__ import annotations

from vibecheck.models import ScanReport, VerifyReport
from vibecheck.redaction import redact_scan_report, redact_verify_report
from vibecheck.report._html_scan import render_scan_html
from vibecheck.report._html_verify import render_verify_html


def render_html(report: ScanReport | VerifyReport) -> str:
    """Render a scan or verify report as one self-contained HTML document."""
    if isinstance(report, VerifyReport):
        return render_verify_html(redact_verify_report(report))
    if isinstance(report, ScanReport):
        return render_scan_html(redact_scan_report(report))
    raise TypeError("render_html expects a ScanReport or VerifyReport")


__all__ = ["render_html"]
