"""Human-readable terminal report for VibeCheck scans."""

from __future__ import annotations

from pathlib import Path

from .. import __version__, masking
from ..models import CheckOutcome, CheckStatus, Confidence, Finding, ScanResult, Severity

__all__ = ["render_terminal"]

_TOOL_LABELS: dict[str, str] = {
    "ruff": "Ruff",
    "bandit": "Bandit",
    "pip-audit": "pip-audit",
    "eslint": "ESLint",
    "npm-audit": "npm audit",
    "semgrep": "Semgrep",
    "gitleaks": "Gitleaks",
    "vibecheck": "VibeCheck",
}

_STATUS_LABELS: dict[CheckStatus, str] = {
    CheckStatus.RAN: "ran",
    CheckStatus.SKIPPED: "skipped",
    CheckStatus.FAILED: "failed",
    CheckStatus.NOT_APPLICABLE: "not needed",
}

_SEVERITY_LABELS: dict[Severity, str] = {
    Severity.FIX_NOW: "Fix now",
    Severity.FIX_SOON: "Fix soon",
    Severity.MINOR: "Minor",
}

_SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.FIX_NOW,
    Severity.FIX_SOON,
    Severity.MINOR,
)

_CONFIDENCE_LABELS: dict[Confidence, str] = {
    Confidence.HIGH: "Likely",
    Confidence.POSSIBLE: "Possible",
}

_SEVERITY_RANK = {
    Severity.FIX_NOW: 0,
    Severity.FIX_SOON: 1,
    Severity.MINOR: 2,
}
_CONFIDENCE_RANK = {
    Confidence.HIGH: 0,
    Confidence.POSSIBLE: 1,
}

_DISCLAIMER = (
    "Disclaimer: static checks only; cannot prove your app is bug-free or that it "
    "works as intended."
)


def _clean(value: object, *, max_len: int = 500) -> str:
    if not isinstance(value, str):
        return ""
    return masking.sanitize_text(masking.mask_secrets(value), max_len=max_len)


def _clean_path(value: object, *, max_len: int = 500) -> str:
    if not isinstance(value, str):
        return ""
    try:
        masked = masking.mask_path(value)
    except Exception:
        masked = masking.mask_secrets(value)
    return masking.sanitize_text(masked, max_len=max_len)


def _tool_label(tool: object) -> str:
    raw = tool if isinstance(tool, str) else ""
    key = raw.strip().lower()
    if key in _TOOL_LABELS:
        return _TOOL_LABELS[key]
    if key.startswith("own/"):
        suffix = key.split("/", 1)[1].upper()
        return _clean(f"VibeCheck {suffix}", max_len=80) or "VibeCheck check"
    return _clean(raw, max_len=80) or "unknown"


def _issue_count(check: CheckOutcome) -> str:
    count = len(check.findings)
    if check.status is CheckStatus.RAN:
        return f"{count} issue" if count == 1 else f"{count} issues"
    if check.status is CheckStatus.FAILED and count > 0:
        return f"{count} issue" if count == 1 else f"{count} issues"
    return "-"


def _check_details(check: CheckOutcome) -> str:
    parts: list[str] = []
    reason = _clean(check.reason, max_len=500)
    if reason:
        parts.append(reason)
    note = _clean(check.note, max_len=500)
    if note:
        parts.append(f"Note: {note}")
    return " | ".join(parts)


def _render_checks(checks: list[CheckOutcome]) -> list[str]:
    lines = ["Checks"]
    rows: list[tuple[str, str, str, str, str]] = []
    for check in checks:
        status_label = _STATUS_LABELS.get(check.status, _clean(str(check.status), max_len=40))
        version = _clean(check.version, max_len=80) if check.version else "-"
        rows.append(
            (
                _tool_label(check.tool),
                status_label,
                _issue_count(check),
                version or "-",
                _check_details(check),
            )
        )
    if not rows:
        lines.append("  (no checks)")
        return lines
    headers = ("Tool", "Status", "Issues", "Version", "Details")
    widths = [max(len(headers[index]), *(len(row[index]) for row in rows)) for index in range(4)]
    header_line = (
        "  "
        + headers[0].ljust(widths[0])
        + "  "
        + headers[1].ljust(widths[1])
        + "  "
        + headers[2].ljust(widths[2])
        + "  "
        + headers[3].ljust(widths[3])
        + "  "
        + headers[4]
    )
    lines.append(header_line.rstrip())
    for row in rows:
        line = (
            "  "
            + row[0].ljust(widths[0])
            + "  "
            + row[1].ljust(widths[1])
            + "  "
            + row[2].ljust(widths[2])
            + "  "
            + row[3].ljust(widths[3])
            + "  "
            + row[4]
        )
        lines.append(line.rstrip())
    return lines


def _finding_rank_key(finding: Finding) -> tuple[int, int, str, int, str, str, str]:
    return (
        _SEVERITY_RANK[finding.severity],
        _CONFIDENCE_RANK[finding.confidence],
        finding.file,
        finding.line,
        finding.rule,
        finding.title,
        finding.id,
    )


def _render_finding(finding: Finding) -> list[str]:
    severity_label = _SEVERITY_LABELS.get(
        finding.severity, _clean(str(finding.severity), max_len=40)
    )
    confidence_label = _CONFIDENCE_LABELS.get(
        finding.confidence, _clean(str(finding.confidence), max_len=40)
    )
    title = _clean(finding.title, max_len=200) or "Issue found"
    file_name = _clean_path(finding.file, max_len=300) or "unknown file"
    line_number = finding.line
    lines = [
        f"  [{severity_label}] {confidence_label} — {title} — {file_name}:{line_number}",
        f"    Rule: {_clean(finding.rule, max_len=120)}",
        f"    What's wrong: {_clean(finding.plain_explanation, max_len=1000)}",
        f"    What could happen: {_clean(finding.what_could_happen, max_len=1000)}",
        f"    Fix prompt: {_clean(finding.fix_prompt, max_len=1000)}",
    ]
    return lines


def render_terminal(
    result: ScanResult,
    *,
    output_dir: Path | None = None,
    json_path: Path | None = None,
) -> str:
    """Render a plain-text report for *result* without ANSI escape codes."""
    version = _clean(result.vibecheck_version, max_len=40) or __version__
    project = _clean_path(result.scanned_folder, max_len=300) or "(unknown project)"
    offline = bool(result.modes.get("offline", False))
    no_ai = bool(result.modes.get("no_ai", False))
    network_mode = "Offline" if offline else "Online"
    if no_ai:
        explanation_mode = "Templates only (local AI disabled)"
    else:
        explanation_mode = "Templates only (local AI not available)"

    lines: list[str] = [
        f"VibeCheck {version} - scan report",
        f"Project: {project}",
        f"Mode: {network_mode}; explanations: {explanation_mode}",
        "",
    ]
    lines.extend(_render_checks(result.checks))
    lines.append("")

    findings = sorted(result.findings, key=_finding_rank_key)
    fix_now = sum(1 for finding in findings if finding.severity is Severity.FIX_NOW)
    fix_soon = sum(1 for finding in findings if finding.severity is Severity.FIX_SOON)
    minor = sum(1 for finding in findings if finding.severity is Severity.MINOR)
    possible = sum(1 for finding in findings if finding.confidence is Confidence.POSSIBLE)

    lines.extend(
        [
            "Summary",
            f"  Fix now: {fix_now}",
            f"  Fix soon: {fix_soon}",
            f"  Minor: {minor}",
            f"  Possible: {possible}",
            "",
        ]
    )

    not_run = sum(
        1 for check in result.checks if check.status in (CheckStatus.SKIPPED, CheckStatus.FAILED)
    )
    complete = not_run == 0
    if not_run > 0:
        lines.append(f"{not_run} checks did not run — this report does not cover everything.")

    if not findings:
        if complete:
            lines.append("No problems were found by the checks that ran.")
        else:
            lines.append("The checks that ran did not report any issues.")
            lines.append(f"{not_run} checks did not run — their areas were not checked.")
        lines.append("")
    else:
        if not_run > 0:
            lines.append("")
        for severity in _SEVERITY_ORDER:
            group = [finding for finding in findings if finding.severity is severity]
            if not group:
                continue
            lines.append(_SEVERITY_LABELS[severity])
            for finding in group:
                lines.extend(_render_finding(finding))
                lines.append("")
        if lines and lines[-1] == "":
            lines.pop()

    lines.append("")

    warnings: list[str] = []
    for warning in result.warnings:
        cleaned = _clean(warning, max_len=500)
        if cleaned:
            warnings.append(cleaned)
    if warnings:
        lines.append("Warnings")
        lines.extend(f"  - {warning}" for warning in warnings)
        lines.append("")

    lines.append(_DISCLAIMER)

    if output_dir is not None or json_path is not None:
        lines.append("")
        if output_dir is not None:
            lines.append(f"Output folder: {_clean_path(str(output_dir), max_len=1000)}")
        if json_path is not None:
            lines.append(f"JSON report: {_clean_path(str(json_path), max_len=1000)}")

    return "\n".join(lines).rstrip("\n") + "\n"
