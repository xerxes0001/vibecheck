"""Deterministic SARIF 2.1.0 export for scan and verify reports."""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Sequence

from vibecheck import __version__
from vibecheck.models import (
    Finding,
    JsonValue,
    ScannerState,
    ScanReport,
    Severity,
    VerifyFinding,
    VerifyReport,
    normalize_relative_path,
)
from vibecheck.redaction import redact_finding, redact_text
from vibecheck.rules import get_rule

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
PROJECT_HOMEPAGE = "https://github.com/MaxwithU19/vibecheck"

_SEVERITY_LEVEL = {
    Severity.FIX_NOW: "error",
    Severity.FIX_SOON: "warning",
    Severity.MINOR: "note",
}
_SEVERITY_RANK = {
    Severity.FIX_NOW: 3,
    Severity.FIX_SOON: 2,
    Severity.MINOR: 1,
}
_NOTIFICATION_STATES = frozenset(
    {ScannerState.MISSING, ScannerState.FAILED, ScannerState.TIMED_OUT}
)
_INCOMPLETE_STATES = frozenset(
    {
        ScannerState.MISSING,
        ScannerState.FAILED,
        ScannerState.SKIPPED,
        ScannerState.TIMED_OUT,
    }
)
_WINDOWS_DRIVE = re.compile(r"^[A-Za-z]:/")


def _level_for(severity: Severity) -> str:
    return _SEVERITY_LEVEL.get(severity, "note")


def _relative_uri(path: str | None) -> str | None:
    normalized = normalize_relative_path(path)
    if normalized is None:
        return None
    if _WINDOWS_DRIVE.match(normalized):
        normalized = normalized[2:]
    normalized = normalized.lstrip("/")
    return normalized or None


def _redact_verify_finding(item: VerifyFinding) -> VerifyFinding:
    return dataclasses.replace(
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
    )


def _entries(
    report: ScanReport | VerifyReport,
) -> list[tuple[Finding, VerifyFinding | None]]:
    if isinstance(report, VerifyReport):
        entries: list[tuple[Finding, VerifyFinding | None]] = []
        for item in report.findings:
            redacted = _redact_verify_finding(item)
            entries.append((redacted.finding, redacted))
        return entries
    if isinstance(report, ScanReport):
        return [(redact_finding(item), None) for item in report.findings]
    raise TypeError("to_sarif requires a ScanReport or VerifyReport")


def _entry_sort_key(entry: tuple[Finding, VerifyFinding | None]) -> tuple[object, ...]:
    finding, _ = entry
    return (
        -_SEVERITY_RANK.get(finding.severity, 0),
        finding.file is None,
        finding.file or "",
        finding.line is None,
        finding.line or 0,
        finding.canonical_rule_id,
        finding.fingerprint,
    )


def _message_text(finding: Finding) -> str:
    parts = [
        redact_text(finding.title),
        redact_text(finding.plain_explanation),
        redact_text(finding.what_could_happen),
    ]
    return "\n\n".join(part for part in parts if part) or "VibeCheck finding"


def _descriptor(
    finding: Finding,
) -> dict[str, JsonValue]:
    canonical = redact_text(finding.canonical_rule_id)
    try:
        metadata = get_rule(finding.canonical_rule_id)
    except KeyError:
        metadata = None
    if metadata is not None:
        short = redact_text(metadata.title)
        full_parts = [
            redact_text(metadata.description),
            redact_text(metadata.what_could_happen),
            redact_text(metadata.remediation),
        ]
        full = " ".join(part for part in full_parts if part)
    else:
        short = redact_text(finding.title) or canonical
        full_parts = [
            redact_text(finding.plain_explanation),
            redact_text(finding.what_could_happen),
            redact_text(finding.fix_prompt),
        ]
        full = " ".join(part for part in full_parts if part) or short
    return {
        "id": canonical,
        "shortDescription": {"text": short},
        "fullDescription": {"text": full},
        "defaultConfiguration": {"level": _level_for(finding.severity)},
    }


def _location(finding: Finding) -> list[JsonValue]:
    uri = _relative_uri(finding.file)
    if uri is None:
        return []
    start_line = finding.line or 1
    region: dict[str, JsonValue] = {"startLine": start_line}
    if finding.end_line is not None and finding.end_line >= start_line:
        region["endLine"] = finding.end_line
    return [
        {
            "physicalLocation": {
                "artifactLocation": {
                    "uri": uri,
                    "uriBaseId": "%SRCROOT%",
                },
                "region": region,
            }
        }
    ]


def _result(
    finding: Finding,
    verify_finding: VerifyFinding | None,
    rule_index: int,
) -> dict[str, JsonValue]:
    properties: dict[str, JsonValue] = {
        "findingId": redact_text(finding.id),
        "fingerprint": redact_text(finding.fingerprint),
        "severity": finding.severity.value,
        "confidence": finding.confidence.value,
        "category": finding.category.value,
        "tool": redact_text(finding.tool),
        "sourceRule": redact_text(finding.rule),
        "fixPrompt": redact_text(finding.fix_prompt),
    }
    if verify_finding is not None:
        properties["verifyStatus"] = verify_finding.status.value
        properties["reasons"] = [redact_text(reason) for reason in verify_finding.reasons]
    return {
        "ruleId": redact_text(finding.canonical_rule_id),
        "ruleIndex": rule_index,
        "level": _level_for(finding.severity),
        "message": {"text": _message_text(finding)},
        "locations": _location(finding),
        "properties": properties,
    }


def _notifications(
    report: ScanReport | VerifyReport,
) -> list[dict[str, JsonValue]]:
    notifications: list[dict[str, JsonValue]] = []
    for status in sorted(
        report.scanner_statuses, key=lambda item: (item.name, item.kind.value)
    ):
        if status.status not in _NOTIFICATION_STATES:
            continue
        reason = redact_text(status.reason)
        text = f"{redact_text(status.name)} {status.status.value}"
        if reason:
            text = f"{text}: {reason}"
        notifications.append(
            {
                "level": "warning",
                "message": {"text": text},
                "descriptor": {"id": redact_text(status.name)},
                "properties": {
                    "status": status.status.value,
                    "outputTruncated": status.output_truncated,
                },
            }
        )
    return notifications


def _is_incomplete(report: ScanReport | VerifyReport) -> bool:
    if isinstance(report, ScanReport):
        return report.summary.incomplete
    return any(
        status.status in _INCOMPLETE_STATES or status.output_truncated
        for status in report.scanner_statuses
    )


def to_sarif(report: ScanReport | VerifyReport) -> dict[str, JsonValue]:
    """Return a deterministic SARIF 2.1.0 document for *report*."""
    entries: Sequence[tuple[Finding, VerifyFinding | None]] = sorted(
        _entries(report), key=_entry_sort_key
    )

    descriptors: dict[str, dict[str, JsonValue]] = {}
    for finding, _ in entries:
        canonical = redact_text(finding.canonical_rule_id)
        if canonical not in descriptors:
            descriptors[canonical] = _descriptor(finding)

    sorted_rule_ids = sorted(descriptors)
    rules = [descriptors[rule_id] for rule_id in sorted_rule_ids]
    rule_indexes = {rule_id: index for index, rule_id in enumerate(sorted_rule_ids)}

    results = [
        _result(
            finding,
            verify_finding,
            rule_indexes[redact_text(finding.canonical_rule_id)],
        )
        for finding, verify_finding in entries
    ]

    incomplete = _is_incomplete(report)
    notifications = _notifications(report)
    invocation: dict[str, JsonValue] = {
        "executionSuccessful": not incomplete,
        "properties": {"incomplete": incomplete},
    }
    if notifications:
        invocation["toolExecutionNotifications"] = notifications

    run: dict[str, JsonValue] = {
        "tool": {
            "driver": {
                "name": "vibecheck",
                "version": __version__,
                "informationUri": PROJECT_HOMEPAGE,
                "rules": rules,
            }
        },
        "invocations": [invocation],
        "results": results,
        "properties": {"generatedAt": redact_text(report.generated_at)},
    }
    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [run],
    }


__all__ = ["to_sarif"]
