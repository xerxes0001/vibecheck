"""Rule metadata and package intelligence models."""

from __future__ import annotations

from dataclasses import dataclass

from vibecheck.models.enums import (
    SCHEMA_VERSION,
    Confidence,
    FindingCategory,
    Severity,
)
from vibecheck.models.finding import Finding
from vibecheck.models.scan import ScannerStatus


@dataclass(frozen=True, slots=True, kw_only=True)
class RuleMetadata:
    """The plain-English description of a canonical rule."""

    id: str
    title: str
    description: str
    what_could_happen: str
    remediation: str
    severity: Severity
    confidence: Confidence
    category: FindingCategory
    source: str
    default_enabled: bool = True
    aliases: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True, kw_only=True)
class PackageRecord:
    """One declared package and what the intelligence lookup knew about it."""

    name: str
    ecosystem: str
    declared_in: str
    version_spec: str = ""
    exists: bool | None = None
    age_days: int | None = None
    typosquat_of: str | None = None
    trusted: bool = False
    lookup_status: str = "not_checked"


@dataclass(frozen=True, slots=True, kw_only=True)
class PackageCheckReport:
    """The complete, immutable result of a package check."""

    schema_version: str = SCHEMA_VERSION
    generated_at: str = ""
    target: str = ""
    packages: tuple[PackageRecord, ...] = ()
    findings: tuple[Finding, ...] = ()
    scanner_statuses: tuple[ScannerStatus, ...] = ()
