"""Deterministic serialization and tolerant v1/v2 deserialization."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import fields, is_dataclass
from enum import Enum
from typing import ClassVar

from vibecheck.models.enums import (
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
from vibecheck.models.finding import Finding, default_canonical_rule_id
from vibecheck.models.scan import (
    AIScanStatus,
    DeployReadiness,
    ProjectProfile,
    ScannerStatus,
    ScanReport,
    ScanSummary,
)
from vibecheck.models.verify import (
    AntiCheatScorecard,
    VerifyEvidence,
    VerifyFinding,
    VerifyReport,
    VerifySummary,
)


def model_to_dict(value: object) -> JsonValue:
    """Serialize a model (or container) into JSON-compatible primitives."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value  # type: ignore[return-value]
    if isinstance(value, Enum):
        return value.value  # type: ignore[return-value]
    if is_dataclass(value) and not isinstance(value, type):
        return {
            field.name: model_to_dict(getattr(value, field.name))
            for field in fields(value)
        }
    if isinstance(value, Mapping):
        return {str(key): model_to_dict(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [model_to_dict(item) for item in value]
    return str(value)


class _Lookups:
    severity: ClassVar[dict[str, Severity]] = {
        "fix_now": Severity.FIX_NOW, "critical": Severity.FIX_NOW, "high": Severity.FIX_NOW,
        "fix_soon": Severity.FIX_SOON, "medium": Severity.FIX_SOON,
        "minor": Severity.MINOR, "low": Severity.MINOR, "info": Severity.MINOR,
    }
    confidence: ClassVar[dict[str, Confidence]] = {item.value: item for item in Confidence}
    category: ClassVar[dict[str, FindingCategory]] = {item.value: item for item in FindingCategory}
    scanner_kind: ClassVar[dict[str, ScannerKind]] = {item.value: item for item in ScannerKind}
    scanner_state: ClassVar[dict[str, ScannerState]] = {item.value: item for item in ScannerState}
    deploy_state: ClassVar[dict[str, DeployState]] = {item.value: item for item in DeployState}
    ai_state: ClassVar[dict[str, AIState]] = {item.value: item for item in AIState}
    verify_status: ClassVar[dict[str, VerifyStatus]] = {item.value: item for item in VerifyStatus}
    evidence_kind: ClassVar[dict[str, VerifyEvidenceKind]] = {item.value: item for item in VerifyEvidenceKind}


def _as_text(value: object) -> str:
    return "" if value is None else str(value)


def _as_int(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _parse_severity(value: object, default: Severity) -> Severity:
    if isinstance(value, Severity):
        return value
    if isinstance(value, str):
        found = _Lookups.severity.get(value.strip().lower())
        if found is not None:
            return found
    return default


def _parse_confidence(value: object, default: Confidence) -> Confidence:
    if isinstance(value, Confidence):
        return value
    if isinstance(value, str):
        return _Lookups.confidence.get(value.strip().lower(), default)
    return default


def _parse_category(value: object) -> FindingCategory:
    if isinstance(value, FindingCategory):
        return value
    if isinstance(value, str):
        return _Lookups.category.get(value.strip().lower(), FindingCategory.QUALITY)
    return FindingCategory.QUALITY


def _str_tuple(value: object) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)):
        return ()
    return tuple(str(item) for item in value)


def finding_from_dict(data: Mapping[str, object]) -> Finding:
    """Build a Finding from any mapping, tolerating missing optional fields."""
    if isinstance(data, Finding):
        return data
    line = _as_int(data.get("line"))
    end_line = _as_int(data.get("end_line"))
    if end_line is not None and (line is None or end_line < line):
        end_line = None
    return Finding(
        id=_as_text(data.get("id")),
        fingerprint=_as_text(data.get("fingerprint")),
        tool=_as_text(data.get("tool")),
        rule=_as_text(data.get("rule")),
        canonical_rule_id=_as_text(data.get("canonical_rule_id")),
        title=_as_text(data.get("title")),
        severity=_parse_severity(data.get("severity"), Severity.FIX_SOON),
        confidence=_parse_confidence(data.get("confidence"), Confidence.MEDIUM),
        category=_parse_category(data.get("category")),
        file=data.get("file") if isinstance(data.get("file"), str) else None,
        line=line,
        end_line=end_line,
        snippet=_as_text(data.get("snippet")),
        symbol=data.get("symbol") if isinstance(data.get("symbol"), str) else None,
        plain_explanation=_as_text(data.get("plain_explanation")),
        what_could_happen=_as_text(data.get("what_could_happen")),
        fix_prompt=_as_text(data.get("fix_prompt")),
    )


def _profile_from_dict(data: Mapping[str, object]) -> ProjectProfile:
    return ProjectProfile(
        root=_as_text(data.get("root")),
        languages=_str_tuple(data.get("languages")),
        frameworks=_str_tuple(data.get("frameworks")),
        package_files=_str_tuple(data.get("package_files")),
        is_git_repo=bool(data.get("is_git_repo", False)),
        file_count=_as_int(data.get("file_count")) or 0,
        ignored_count=_as_int(data.get("ignored_count")) or 0,
        total_bytes=_as_int(data.get("total_bytes")) or 0,
        warnings=_str_tuple(data.get("warnings")),
    )


def _scanner_status_from_dict(data: Mapping[str, object]) -> ScannerStatus:
    return ScannerStatus(
        name=_as_text(data.get("name")),
        kind=_Lookups.scanner_kind.get(
            _as_text(data.get("kind")).lower(), ScannerKind.EXTERNAL
        ),
        status=_Lookups.scanner_state.get(
            _as_text(data.get("status")).lower(), ScannerState.FAILED
        ),
        reason=_as_text(data.get("reason")),
        duration_ms=_as_int(data.get("duration_ms")) or 0,
        findings_count=_as_int(data.get("findings_count")) or 0,
        fallback_for=(
            data.get("fallback_for")
            if isinstance(data.get("fallback_for"), str)
            else None
        ),
        version=(
            data.get("version") if isinstance(data.get("version"), str) else None
        ),
        output_truncated=bool(data.get("output_truncated", False)),
    )


def _readiness_from_dict(data: Mapping[str, object]) -> DeployReadiness:
    state = _Lookups.deploy_state.get(
        _as_text(data.get("state")), DeployState.FIX_BEFORE_LAUNCH
    )
    label = _as_text(data.get("label")) or state.value
    return DeployReadiness(
        state=state,
        label=label,
        reasons=_str_tuple(data.get("reasons")),
        fix_now_count=_as_int(data.get("fix_now_count")) or 0,
        fix_soon_count=_as_int(data.get("fix_soon_count")) or 0,
        critical_secret_count=_as_int(data.get("critical_secret_count")) or 0,
        incomplete=bool(data.get("incomplete", False)),
    )


def _summary_from_dict(data: Mapping[str, object]) -> ScanSummary:
    return ScanSummary(
        total=_as_int(data.get("total")) or 0,
        fix_now=_as_int(data.get("fix_now")) or 0,
        fix_soon=_as_int(data.get("fix_soon")) or 0,
        minor=_as_int(data.get("minor")) or 0,
        high_confidence=_as_int(data.get("high_confidence")) or 0,
        scanners_ran=_as_int(data.get("scanners_ran")) or 0,
        scanners_missing=_as_int(data.get("scanners_missing")) or 0,
        scanners_failed=_as_int(data.get("scanners_failed")) or 0,
        scanners_skipped=_as_int(data.get("scanners_skipped")) or 0,
        scanners_timed_out=_as_int(data.get("scanners_timed_out")) or 0,
        incomplete=bool(data.get("incomplete", False)),
    )


def _ai_from_dict(data: Mapping[str, object]) -> AIScanStatus:
    return AIScanStatus(
        requested=bool(data.get("requested", False)),
        dry_run=bool(data.get("dry_run", False)),
        status=_Lookups.ai_state.get(
            _as_text(data.get("status")), AIState.DISABLED
        ),
        provider=(
            data.get("provider") if isinstance(data.get("provider"), str) else None
        ),
        model=data.get("model") if isinstance(data.get("model"), str) else None,
        files_considered=_as_int(data.get("files_considered")) or 0,
        token_estimate=_as_int(data.get("token_estimate")) or 0,
        reason=_as_text(data.get("reason")),
    )


def scan_report_from_dict(data: Mapping[str, object]) -> ScanReport:
    """Build a ScanReport from the canonical JSON object shape."""
    return ScanReport(
        schema_version=_as_text(data.get("schema_version")) or SCHEMA_VERSION,
        generated_at=_as_text(data.get("generated_at")),
        target=_as_text(data.get("target")),
        profile=_profile_from_dict(data.get("profile") or {}),
        findings=tuple(
            finding_from_dict(item)
            for item in (data.get("findings") or [])
            if isinstance(item, Mapping)
        ),
        scanner_statuses=tuple(
            _scanner_status_from_dict(item)
            for item in (data.get("scanner_statuses") or [])
            if isinstance(item, Mapping)
        ),
        readiness=_readiness_from_dict(data.get("readiness") or {}),
        summary=_summary_from_dict(data.get("summary") or {}),
        ai=_ai_from_dict(data.get("ai") or {}),
    )


def _evidence_from_dict(data: Mapping[str, object]) -> VerifyEvidence:
    return VerifyEvidence(
        kind=_Lookups.evidence_kind.get(
            _as_text(data.get("kind")), VerifyEvidenceKind.SUPPRESSION
        ),
        file=data.get("file") if isinstance(data.get("file"), str) else None,
        line=_as_int(data.get("line")),
        end_line=_as_int(data.get("end_line")),
        snippet=_as_text(data.get("snippet")),
    )


def _verify_finding_from_dict(data: Mapping[str, object]) -> VerifyFinding:
    raw_finding = data.get("finding")
    finding = finding_from_dict(
        raw_finding if isinstance(raw_finding, Mapping) else {}
    )
    return VerifyFinding(
        finding=finding,
        status=_Lookups.verify_status.get(
            _as_text(data.get("status")), VerifyStatus.NEW
        ),
        reasons=_str_tuple(data.get("reasons")),
        evidence=tuple(
            _evidence_from_dict(item)
            for item in (data.get("evidence") or [])
            if isinstance(item, Mapping)
        ),
        previous_fingerprint=(
            data.get("previous_fingerprint")
            if isinstance(data.get("previous_fingerprint"), str)
            else None
        ),
    )


def _int_field(data: Mapping[str, object], key: str) -> int:
    return _as_int(data.get(key)) or 0


def _bool_field(data: Mapping[str, object], key: str) -> bool:
    return bool(data.get(key, False))


def verify_report_from_dict(data: Mapping[str, object]) -> VerifyReport:
    """Build a VerifyReport from the canonical JSON object shape."""
    raw_scorecard = data.get("scorecard")
    scorecard_data: Mapping[str, object] = (
        raw_scorecard if isinstance(raw_scorecard, Mapping) else {}
    )
    scorecard = AntiCheatScorecard(
        triggered=_bool_field(scorecard_data, "triggered"),
        suppression_count=_int_field(scorecard_data, "suppression_count"),
        swallowed_exception_count=_int_field(
            scorecard_data, "swallowed_exception_count"
        ),
        test_sabotage_count=_int_field(scorecard_data, "test_sabotage_count"),
        moved_secret_count=_int_field(scorecard_data, "moved_secret_count"),
        summary=_as_text(scorecard_data.get("summary")),
    )
    raw_summary = data.get("summary")
    summary_data: Mapping[str, object] = (
        raw_summary if isinstance(raw_summary, Mapping) else {}
    )
    verify_summary = VerifySummary(
        total=_int_field(summary_data, "total"),
        fixed=_int_field(summary_data, "fixed"),
        still_open=_int_field(summary_data, "still_open"),
        new=_int_field(summary_data, "new"),
        cheated=_int_field(summary_data, "cheated"),
    )
    return VerifyReport(
        schema_version=_as_text(data.get("schema_version")) or SCHEMA_VERSION,
        generated_at=_as_text(data.get("generated_at")),
        target=_as_text(data.get("target")),
        baseline_source=_as_text(data.get("baseline_source")),
        git_base=(
            data.get("git_base") if isinstance(data.get("git_base"), str) else None
        ),
        findings=tuple(
            _verify_finding_from_dict(item)
            for item in (data.get("findings") or [])
            if isinstance(item, Mapping)
        ),
        scorecard=scorecard,
        summary=verify_summary,
        scanner_statuses=tuple(
            _scanner_status_from_dict(item)
            for item in (data.get("scanner_statuses") or [])
            if isinstance(item, Mapping)
        ),
    )


def _category_for_canonical(canonical: str) -> FindingCategory:
    parts = canonical.split(".")
    if len(parts) >= 2:
        return _Lookups.category.get(
            parts[1].replace("-", "_"), FindingCategory.QUALITY
        )
    return FindingCategory.QUALITY


def _canonical_for_legacy(tool: str, rule: str) -> str:
    from vibecheck.rule_ids import canonical_rule_id_for

    resolved = canonical_rule_id_for(tool, rule)
    return resolved or default_canonical_rule_id(tool, rule)


def coerce_legacy_finding(data: Mapping[str, object]) -> Finding:
    """Coerce a v1 finding object (or array element) into a v2 Finding."""
    tool = _as_text(data.get("tool"))
    rule = _as_text(data.get("rule"))
    canonical = (
        _as_text(data.get("canonical_rule_id"))
        or _canonical_for_legacy(tool, rule)
    )
    category = _parse_category(data.get("category"))
    if "category" not in data:
        category = _category_for_canonical(canonical)
    line = _as_int(data.get("line"))
    end_line = _as_int(data.get("end_line"))
    return Finding(
        tool=tool,
        rule=rule,
        canonical_rule_id=canonical,
        title=_as_text(data.get("title")) or rule or "Finding",
        severity=_parse_severity(data.get("severity"), Severity.FIX_SOON),
        confidence=_parse_confidence(data.get("confidence"), Confidence.MEDIUM),
        category=category,
        file=data.get("file") if isinstance(data.get("file"), str) else None,
        line=line,
        end_line=end_line,
        snippet=_as_text(data.get("snippet")),
        symbol=data.get("symbol") if isinstance(data.get("symbol"), str) else None,
        plain_explanation=_as_text(data.get("plain_explanation")),
        what_could_happen=_as_text(data.get("what_could_happen")),
        fix_prompt=_as_text(data.get("fix_prompt")),
    )
