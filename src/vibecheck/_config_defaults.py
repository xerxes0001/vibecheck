"""Configuration data models, defaults, and rule application."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import MappingProxyType

from vibecheck.models import Confidence, Finding, Severity
from vibecheck.rules import canonicalize_finding


class ConfigError(ValueError):
    """Raised when configuration is invalid or unsafe."""


_MAX_CONFIG_BYTES = 262_144
_LIMIT_DEFAULTS = {
    "max_files": 50_000,
    "max_file_bytes": 1_048_576,
    "max_total_file_bytes": 104_857_600,
    "max_scanner_output_bytes": 10_485_760,
}
_LIMIT_CEILINGS = {
    "max_files": 200_000,
    "max_file_bytes": 8_388_608,
    "max_total_file_bytes": 1_073_741_824,
    "max_scanner_output_bytes": 67_108_864,
}


@dataclass(frozen=True, slots=True, kw_only=True)
class RuleOverride:
    enabled: bool = True
    severity: Severity | None = None
    confidence: Confidence | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class ScanOverrides:
    offline: bool | None = None
    fail_on: Severity | None = None
    include: tuple[str, ...] | None = None
    exclude: tuple[str, ...] | None = None
    no_cache: bool = False
    concurrency: int | None = None
    runner_timeout_seconds: float | None = None
    ai_requested: bool = False
    ai_dry_run: bool = False
    ai_max_files: int | None = None
    config_path: Path | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class VibeCheckConfig:
    schema_version: int = 1
    offline: bool = False
    fail_on: Severity | None = Severity.FIX_NOW
    concurrency: int = 4
    runner_timeout_seconds: float = 120.0
    scan_timeout_seconds: float = 600.0
    max_files: int = 50_000
    max_file_bytes: int = 1_048_576
    max_total_file_bytes: int = 104_857_600
    max_scanner_output_bytes: int = 10_485_760
    include: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()
    disabled_rules: frozenset[str] = frozenset()
    rule_overrides: Mapping[str, RuleOverride] = field(
        default_factory=lambda: MappingProxyType({})
    )
    trusted_packages: tuple[str, ...] = ()
    cache_enabled: bool = True
    cache_dir: Path | None = None
    ai_max_files: int = 20
    ai_timeout_seconds: float = 60.0
    sources: tuple[str, ...] = ("defaults",)


def apply_rule_config(
    findings: list[Finding], config: VibeCheckConfig
) -> list[Finding]:
    """Canonicalize findings and apply disabled-rule and override settings."""
    adjusted: list[Finding] = []
    for raw in findings:
        finding = canonicalize_finding(raw)
        if finding.canonical_rule_id in config.disabled_rules:
            continue
        override = config.rule_overrides.get(finding.canonical_rule_id)
        if override is not None:
            if not override.enabled:
                continue
            changes: dict[str, object] = {}
            if override.severity is not None:
                changes["severity"] = override.severity
            if override.confidence is not None:
                changes["confidence"] = override.confidence
            if changes:
                finding = replace(finding, **changes)
        adjusted.append(finding)
    return adjusted
