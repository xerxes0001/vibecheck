"""Shared normalization and redaction helpers for brief construction."""

from __future__ import annotations

from typing import Final

from vibecheck.graph.models import GraphNode
from vibecheck.lenses import LensRun
from vibecheck.merge import merge_findings
from vibecheck.models import Finding, ScanReport, Severity
from vibecheck.redaction import redact_findings, redact_text

_RISK_SORT_RANK: Final[dict[Severity | None, int]] = {
    Severity.FIX_NOW: 0,
    Severity.FIX_SOON: 1,
    Severity.MINOR: 2,
    None: 3,
}
_SEVERITY_ORDER: Final[dict[Severity, int]] = {
    Severity.FIX_NOW: 0,
    Severity.FIX_SOON: 1,
    Severity.MINOR: 2,
}


def _unique_redacted(
    values: object, *, limit: int | None = None
) -> tuple[str, ...]:
    seen: set[str] = set()
    result: list[str] = []
    for raw in values:  # type: ignore[union-attr]
        text = redact_text(str(raw)).strip()
        if not text or text in seen:
            continue
        seen.add(text)
        result.append(text)
        if limit is not None and len(result) >= limit:
            break
    return tuple(result)


def _merged_findings(
    scan_report: ScanReport, lens_result: LensRun | None
) -> tuple[Finding, ...]:
    lens_findings = lens_result.findings if lens_result is not None else ()
    merged = merge_findings(
        redact_findings([*scan_report.findings, *lens_findings])
    )
    return tuple(merged)


def _human_join(values: tuple[str, ...]) -> str:
    if not values:
        return ""
    if len(values) == 1:
        return values[0]
    if len(values) == 2:
        return f"{values[0]} and {values[1]}"
    return ", ".join(values[:-1]) + f", and {values[-1]}"


def _node_display(node: GraphNode | None, fallback: str) -> str:
    if node is None:
        return redact_text(fallback)
    return redact_text(node.file or node.label or node.id)


__all__ = [
    "_RISK_SORT_RANK",
    "_SEVERITY_ORDER",
    "_human_join",
    "_merged_findings",
    "_node_display",
    "_unique_redacted",
]
