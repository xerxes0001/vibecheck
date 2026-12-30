"""Verification report models."""

from __future__ import annotations

from dataclasses import dataclass

from vibecheck.models.enums import SCHEMA_VERSION, VerifyEvidenceKind, VerifyStatus
from vibecheck.models.finding import Finding
from vibecheck.models.scan import ScannerStatus


@dataclass(frozen=True, slots=True, kw_only=True)
class VerifyEvidence:
    """One piece of anti-cheat evidence attached to a verification finding."""

    kind: VerifyEvidenceKind
    file: str | None
    line: int | None
    end_line: int | None = None
    snippet: str = ""


@dataclass(frozen=True, slots=True, kw_only=True)
class VerifyFinding:
    """A baseline finding with its verification classification."""

    finding: Finding
    status: VerifyStatus
    reasons: tuple[str, ...] = ()
    evidence: tuple[VerifyEvidence, ...] = ()
    previous_fingerprint: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class AntiCheatScorecard:
    """Summary counts of the anti-cheat detectors."""

    triggered: bool = False
    suppression_count: int = 0
    swallowed_exception_count: int = 0
    test_sabotage_count: int = 0
    moved_secret_count: int = 0
    summary: str = ""


@dataclass(frozen=True, slots=True, kw_only=True)
class VerifySummary:
    """Counts of verification outcomes."""

    total: int = 0
    fixed: int = 0
    still_open: int = 0
    new: int = 0
    cheated: int = 0


@dataclass(frozen=True, slots=True, kw_only=True)
class VerifyReport:
    """The complete, immutable result of one verification run."""

    schema_version: str = SCHEMA_VERSION
    generated_at: str = ""
    target: str = ""
    baseline_source: str = ""
    git_base: str | None = None
    findings: tuple[VerifyFinding, ...] = ()
    scorecard: AntiCheatScorecard = AntiCheatScorecard()
    summary: VerifySummary = VerifySummary()
    scanner_statuses: tuple[ScannerStatus, ...] = ()
