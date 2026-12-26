"""Minimal JSON report writer for VibeCheck scans."""

from __future__ import annotations

import json
import os
from typing import Any

from .. import masking, paths
from ..models import (
    SCHEMA_VERSION,
    CheckOutcome,
    CheckStatus,
    Confidence,
    Finding,
    ScanResult,
    Severity,
)

__all__ = ["build_json_payload", "render_json", "write_json_report"]

_SEVERITY_RANK = {
    Severity.FIX_NOW: 0,
    Severity.FIX_SOON: 1,
    Severity.MINOR: 2,
}
_CONFIDENCE_RANK = {
    Confidence.HIGH: 0,
    Confidence.POSSIBLE: 1,
}


def _clean(value: object, *, max_len: int = 500) -> str:
    if not isinstance(value, str):
        return ""
    return masking.sanitize_text(masking.mask_secrets(value), max_len=max_len)


def _folder_name(value: object) -> str:
    if not isinstance(value, str):
        return ""
    text = value.replace("\\", "/").strip()
    while text.endswith("/") and len(text) > 1:
        text = text[:-1]
    if "/" in text:
        text = text.rsplit("/", 1)[-1]
    if text in ("", ".", ".."):
        return ""
    return masking.mask_path(text)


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


def _check_counts(checks: list[CheckOutcome]) -> dict[str, int]:
    counts = {
        "ran": 0,
        "skipped": 0,
        "failed": 0,
        "not_applicable": 0,
        "not_run": 0,
    }
    for check in checks:
        if check.status is CheckStatus.RAN:
            counts["ran"] += 1
        elif check.status is CheckStatus.SKIPPED:
            counts["skipped"] += 1
        elif check.status is CheckStatus.FAILED:
            counts["failed"] += 1
        elif check.status is CheckStatus.NOT_APPLICABLE:
            counts["not_applicable"] += 1
    counts["not_run"] = counts["skipped"] + counts["failed"]
    return counts


def build_json_payload(result: ScanResult) -> dict[str, Any]:
    """Build the JSON report payload for *result* (no absolute paths or secrets)."""
    ordered_findings = sorted(result.findings, key=_finding_rank_key)
    counts = _check_counts(result.checks)
    fix_now = sum(1 for finding in ordered_findings if finding.severity is Severity.FIX_NOW)
    fix_soon = sum(1 for finding in ordered_findings if finding.severity is Severity.FIX_SOON)
    minor = sum(1 for finding in ordered_findings if finding.severity is Severity.MINOR)
    possible = sum(1 for finding in ordered_findings if finding.confidence is Confidence.POSSIBLE)

    warnings: list[str] = []
    for warning in result.warnings:
        cleaned = _clean(warning)
        if cleaned:
            warnings.append(cleaned)

    return {
        "schema_version": result.schema_version or SCHEMA_VERSION,
        "vibecheck_version": result.vibecheck_version,
        "generated_at": result.generated_at,
        "scanned_folder": _folder_name(result.scanned_folder),
        "modes": dict(result.modes),
        "summary": {
            "complete": counts["not_run"] == 0,
            "total": len(ordered_findings),
            "fix_now": fix_now,
            "fix_soon": fix_soon,
            "minor": minor,
            "possible": possible,
            "checks": counts,
        },
        "checks": [check.to_dict() for check in result.checks],
        "findings": [finding.to_dict() for finding in ordered_findings],
        "warnings": warnings,
    }


def render_json(result: ScanResult) -> str:
    """Render the JSON report as deterministic, pretty-printed text."""
    payload = build_json_payload(result)
    return json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False) + "\n"


def write_json_report(result: ScanResult, path: str | os.PathLike[str]) -> None:
    """Atomically write the JSON report to *path*."""
    paths.atomic_write_text(path, render_json(result))
