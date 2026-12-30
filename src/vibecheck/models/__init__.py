"""Canonical v2 data models for VibeCheck.

Every scan, verify, package and readiness result crosses a module boundary as
one of these immutable records. Serialization is deterministic: enums become
their string values, tuples become arrays, and no declared field is omitted.
"""

from __future__ import annotations

from vibecheck.models.enums import (
    FINGERPRINT_VERSION,
    SCHEMA_VERSION,
    AIState,
    Confidence,
    DeployState,
    FindingCategory,
    JsonValue,
    ScannerKind,
    ScannerState,
    Severity,
    VerifyEvidenceKind,
    VerifyStatus,
)
from vibecheck.models.finding import (
    MAX_ANCHOR_CHARS,
    NO_ANCHOR,
    Finding,
    default_canonical_rule_id,
    fingerprint_for,
    make_finding_id,
    normalize_code_anchor,
    normalize_relative_path,
    safe_rule_fragment,
)
from vibecheck.models.packages import (
    PackageCheckReport,
    PackageRecord,
    RuleMetadata,
)
from vibecheck.models.scan import (
    AIScanStatus,
    DeployReadiness,
    ProjectProfile,
    ScannerStatus,
    ScanReport,
    ScanSummary,
)
from vibecheck.models.serialization import (
    coerce_legacy_finding,
    finding_from_dict,
    model_to_dict,
    scan_report_from_dict,
    verify_report_from_dict,
)
from vibecheck.models.verify import (
    AntiCheatScorecard,
    VerifyEvidence,
    VerifyFinding,
    VerifyReport,
    VerifySummary,
)

__all__ = [
    "FINGERPRINT_VERSION",
    "MAX_ANCHOR_CHARS",
    "NO_ANCHOR",
    "SCHEMA_VERSION",
    "AIScanStatus",
    "AIState",
    "AntiCheatScorecard",
    "Confidence",
    "DeployReadiness",
    "DeployState",
    "Finding",
    "FindingCategory",
    "JsonValue",
    "PackageCheckReport",
    "PackageRecord",
    "ProjectProfile",
    "RuleMetadata",
    "ScanReport",
    "ScanSummary",
    "ScannerKind",
    "ScannerState",
    "ScannerStatus",
    "Severity",
    "VerifyEvidence",
    "VerifyEvidenceKind",
    "VerifyFinding",
    "VerifyReport",
    "VerifyStatus",
    "VerifySummary",
    "coerce_legacy_finding",
    "default_canonical_rule_id",
    "finding_from_dict",
    "fingerprint_for",
    "make_finding_id",
    "model_to_dict",
    "normalize_code_anchor",
    "normalize_relative_path",
    "safe_rule_fragment",
    "scan_report_from_dict",
    "verify_report_from_dict",
]
