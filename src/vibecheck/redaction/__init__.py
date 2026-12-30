"""One redactor for every VibeCheck output."""

from __future__ import annotations

from vibecheck.redaction.patterns import (
    MASK_STARS,
    REDACTED,
    SENSITIVE_KEY_TOKENS,
)
from vibecheck.redaction.payload import (
    is_sensitive_key,
    redact_payload,
    redacted_keys,
)
from vibecheck.redaction.reports import redact_scan_report, redact_verify_report
from vibecheck.redaction.text import (
    mask_secret,
    redact_finding,
    redact_findings,
    redact_text,
)

__all__ = [
    "MASK_STARS",
    "REDACTED",
    "SENSITIVE_KEY_TOKENS",
    "is_sensitive_key",
    "mask_secret",
    "redact_finding",
    "redact_findings",
    "redact_payload",
    "redact_scan_report",
    "redact_text",
    "redact_verify_report",
    "redacted_keys",
]
