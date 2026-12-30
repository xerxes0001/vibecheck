"""Canonical JSON serializers for scan and verify reports.

The serializers consume immutable, already-redacted models only. Declared
fields keep their declaration order, so identical reports produce byte-for-byte
identical output apart from the report's own timestamp field.
"""

from __future__ import annotations

import json

from vibecheck.models import JsonValue, ScanReport, VerifyReport, model_to_dict
from vibecheck.redaction import redact_scan_report, redact_verify_report


def _dump(payload: JsonValue) -> str:
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def report_to_json(report: ScanReport | VerifyReport) -> str:
    """Serialize a scan or verify report to canonical JSON."""
    if isinstance(report, VerifyReport):
        return verify_to_json(report)
    if isinstance(report, ScanReport):
        return _dump(model_to_dict(redact_scan_report(report)))
    raise TypeError("report_to_json expects a ScanReport or VerifyReport")


def verify_to_json(report: VerifyReport) -> str:
    """Serialize a verify report to canonical JSON."""
    if not isinstance(report, VerifyReport):
        raise TypeError("verify_to_json expects a VerifyReport")
    return _dump(model_to_dict(redact_verify_report(report)))


__all__ = ["report_to_json", "verify_to_json"]
