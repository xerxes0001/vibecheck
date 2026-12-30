"""Doctor report data models."""

from __future__ import annotations

from dataclasses import dataclass, field

from vibecheck.models import SCHEMA_VERSION, FindingCategory, Severity


@dataclass(frozen=True, slots=True, kw_only=True)
class InstallHint:
    """One concrete install command, written for one operating system."""

    os: str
    command: str


@dataclass(frozen=True, slots=True, kw_only=True)
class ScannerInventory:
    """What doctor found for one external scanner."""

    name: str
    binary: str
    installed: bool
    version: str | None = None
    install_command: str = ""
    install_hints: tuple[InstallHint, ...] = ()
    fallback_rule_ids: tuple[str, ...] = ()
    note: str = ""


@dataclass(frozen=True, slots=True, kw_only=True)
class BuiltinRuleCoverage:
    """One built-in rule that keeps working when external tools are absent."""

    id: str
    title: str
    category: FindingCategory
    severity: Severity


@dataclass(frozen=True, slots=True, kw_only=True)
class DoctorLimits:
    """Configured resource limits, echoed so a user can see what applies."""

    concurrency: int = 0
    runner_timeout_seconds: float = 0.0
    scan_timeout_seconds: float = 0.0
    max_files: int = 0
    max_file_bytes: int = 0
    max_total_file_bytes: int = 0
    max_scanner_output_bytes: int = 0
    ai_max_files: int = 0
    cache_enabled: bool = True


@dataclass(frozen=True, slots=True, kw_only=True)
class DoctorSummary:
    """Installed versus missing counts."""

    installed: int = 0
    missing: int = 0
    total: int = 0


@dataclass(frozen=True, slots=True, kw_only=True)
class DoctorReport:
    """The complete, deterministic result of a doctor check."""

    schema_version: str = SCHEMA_VERSION
    platform: str = ""
    offline: bool = True
    scanners: tuple[ScannerInventory, ...] = ()
    builtin_coverage: tuple[BuiltinRuleCoverage, ...] = ()
    limits: DoctorLimits = field(default_factory=DoctorLimits)
    summary: DoctorSummary = field(default_factory=DoctorSummary)


@dataclass(frozen=True, slots=True, kw_only=True)
class _ToolSpec:
    name: str
    binary: str
    probe_args: tuple[str, ...]
    fallback_rule_ids: tuple[str, ...]
    install_hints: tuple[InstallHint, ...]
    note: str = ""


