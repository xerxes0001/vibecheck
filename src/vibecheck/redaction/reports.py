"""Whole-report redaction helpers."""

from __future__ import annotations

import dataclasses
from collections.abc import Iterable

from vibecheck.models import ScannerStatus, ScanReport, VerifyReport
from vibecheck.redaction.text import redact_finding, redact_text


def _redact_statuses(
    statuses: Iterable[ScannerStatus],
) -> tuple[ScannerStatus, ...]:
    return tuple(
        dataclasses.replace(
            status,
            name=redact_text(status.name),
            reason=redact_text(status.reason),
            version=redact_text(status.version) if status.version else status.version,
            fallback_for=(
                redact_text(status.fallback_for) if status.fallback_for else None
            ),
        )
        for status in statuses
    )


def redact_scan_report(report: ScanReport) -> ScanReport:
    """Apply a final redaction pass to every string in a scan report."""
    profile = dataclasses.replace(
        report.profile,
        root=redact_text(report.profile.root),
        languages=tuple(redact_text(item) for item in report.profile.languages),
        frameworks=tuple(redact_text(item) for item in report.profile.frameworks),
        package_files=tuple(redact_text(item) for item in report.profile.package_files),
        warnings=tuple(redact_text(item) for item in report.profile.warnings),
    )
    findings = tuple(redact_finding(item) for item in report.findings)
    statuses = tuple(_redact_statuses(report.scanner_statuses))
    readiness = dataclasses.replace(
        report.readiness,
        label=redact_text(report.readiness.label),
        reasons=tuple(redact_text(item) for item in report.readiness.reasons),
    )
    ai = dataclasses.replace(
        report.ai,
        provider=redact_text(report.ai.provider) if report.ai.provider else None,
        model=redact_text(report.ai.model) if report.ai.model else None,
        reason=redact_text(report.ai.reason),
    )
    return dataclasses.replace(
        report,
        target=redact_text(report.target),
        profile=profile,
        findings=findings,
        scanner_statuses=statuses,
        readiness=readiness,
        ai=ai,
    )


def redact_verify_report(report: VerifyReport) -> VerifyReport:
    """Apply a final redaction pass to every string in a verify report."""
    findings = tuple(
        dataclasses.replace(
            item,
            finding=redact_finding(item.finding),
            reasons=tuple(redact_text(reason) for reason in item.reasons),
            evidence=tuple(
                dataclasses.replace(
                    evidence,
                    file=redact_text(evidence.file) if evidence.file else None,
                    snippet=redact_text(evidence.snippet),
                )
                for evidence in item.evidence
            ),
            previous_fingerprint=(
                redact_text(item.previous_fingerprint)
                if item.previous_fingerprint
                else None
            ),
        )
        for item in report.findings
    )
    scorecard = dataclasses.replace(
        report.scorecard,
        summary=redact_text(report.scorecard.summary),
    )
    return dataclasses.replace(
        report,
        target=redact_text(report.target),
        baseline_source=redact_text(report.baseline_source),
        git_base=redact_text(report.git_base) if report.git_base else None,
        findings=findings,
        scorecard=scorecard,
        scanner_statuses=tuple(_redact_statuses(report.scanner_statuses)),
    )
