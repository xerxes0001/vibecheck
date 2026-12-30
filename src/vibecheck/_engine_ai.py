"""Optional AI-review merge step for the scan pipeline."""

from __future__ import annotations

import dataclasses

from vibecheck._engine_summary import (
    _REASON_LIMIT,
    _build_summary,
    _scanner_state_for_ai,
)
from vibecheck.config import ScanOverrides, VibeCheckConfig, apply_rule_config
from vibecheck.filesystem import FileIndex
from vibecheck.merge import merge_findings, sort_findings
from vibecheck.models import (
    AIScanStatus,
    AIState,
    Finding,
    ScannerKind,
    ScannerState,
    ScannerStatus,
    ScanReport,
)
from vibecheck.redaction import redact_finding, redact_text


def apply_ai_review(
    report: ScanReport,
    index: FileIndex,
    effective: VibeCheckConfig,
    overrides: ScanOverrides | None,
    ai_reviewer: object | None,
) -> ScanReport:
    profile = report.profile
    findings = list(report.findings)
    scanner_statuses = list(report.scanner_statuses)
    readiness = report.readiness
    incomplete = report.summary.incomplete
    requested_ai = bool(overrides and overrides.ai_requested)
    if requested_ai and ai_reviewer is None:
        report = dataclasses.replace(
            report,
            ai=AIScanStatus(
                requested=True,
                dry_run=bool(overrides and overrides.ai_dry_run) if overrides else False,
                status=AIState.SKIPPED,
                reason="AI reviewer is not available in this build",
            ),
        )
    elif requested_ai and ai_reviewer is not None:
        dry_run = bool(overrides and overrides.ai_dry_run) if overrides else False
        try:
            ai_findings, ai_status = ai_reviewer.review(  # type: ignore[attr-defined]
                report, index, dry_run=dry_run
            )
            ai_findings = [
                redact_finding(item) for item in ai_findings if isinstance(item, Finding)
            ]
        except Exception as error:  # noqa: BLE001 - AI failures never break a scan
            ai_findings = []
            ai_status = AIScanStatus(
                requested=True,
                dry_run=dry_run,
                status=AIState.FAILED,
                reason=redact_text(str(error))[:_REASON_LIMIT]
                or "AI review failed",
            )
        ai_configured = apply_rule_config(ai_findings, effective)
        ai_scanner_status = ScannerStatus(
            name="ai-review",
            kind=ScannerKind.AI,
            status=_scanner_state_for_ai(ai_status.status),
            reason=ai_status.reason,
            findings_count=len(ai_configured),
        )
        merged_statuses = sorted(
            [*scanner_statuses, ai_scanner_status],
            key=lambda status: (status.name, status.kind.value),
        )
        merged_findings = merge_findings([*findings, *ai_configured])
        incomplete = incomplete or ai_scanner_status.status is ScannerState.FAILED
        report = ScanReport(
            generated_at=report.generated_at,
            target=report.target,
            profile=profile,
            findings=tuple(sort_findings(merged_findings)),
            scanner_statuses=tuple(merged_statuses),
            readiness=readiness,
            summary=_build_summary(merged_findings, merged_statuses, incomplete),
            ai=ai_status,
        )
    return report
