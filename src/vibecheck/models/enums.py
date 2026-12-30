"""Enums and shared constants for canonical VibeCheck models."""

from __future__ import annotations

from enum import Enum
from typing import Final, TypeAlias

SCHEMA_VERSION: Final[str] = "2.0"
FINGERPRINT_VERSION: Final[str] = "fp1"

JsonValue: TypeAlias = (
    None | bool | int | float | str | list["JsonValue"] | dict[str, "JsonValue"]
)


class Severity(str, Enum):
    """How soon a person should act on a finding."""

    FIX_NOW = "fix_now"
    FIX_SOON = "fix_soon"
    MINOR = "minor"
    # v1 compatibility aliases, serialized as their new value
    CRITICAL = "fix_now"  # noqa: PIE796
    HIGH = "fix_now"  # noqa: PIE796
    MEDIUM = "fix_soon"  # noqa: PIE796
    LOW = "minor"  # noqa: PIE796
    INFO = "minor"  # noqa: PIE796


class Confidence(str, Enum):
    """How sure the tool is that a finding is real."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class FindingCategory(str, Enum):
    """The broad area a finding belongs to."""

    SECRETS = "secrets"
    AUTH = "auth"
    SUPPLY_CHAIN = "supply_chain"
    BAAS = "baas"
    QUALITY = "quality"


class ScannerKind(str, Enum):
    """Where a scanner comes from."""

    BUILTIN = "builtin"
    EXTERNAL = "external"
    AI = "ai"


class ScannerState(str, Enum):
    """What actually happened when a scanner was asked to run."""

    RAN = "ran"
    MISSING = "missing"
    FAILED = "failed"
    SKIPPED = "skipped"
    TIMED_OUT = "timed_out"
    CACHED = "cached"


class DeployState(str, Enum):
    """The top-line deploy readiness banner."""

    READY_TO_SHIP = "READY TO SHIP"
    FIX_BEFORE_LAUNCH = "FIX BEFORE LAUNCH"
    DO_NOT_DEPLOY = "DO NOT DEPLOY — CRITICAL LEAKS"


class AIState(str, Enum):
    """Whether the optional semantic review layer ran."""

    DISABLED = "disabled"
    DRY_RUN = "dry_run"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"


class VerifyStatus(str, Enum):
    """How a baseline finding compares with the current scan."""

    FIXED = "FIXED"
    STILL_OPEN = "STILL_OPEN"
    NEW = "NEW"
    CHEATED = "CHEATED"


class VerifyEvidenceKind(str, Enum):
    """The kinds of anti-cheat evidence a diff can raise."""

    SUPPRESSION = "suppression"
    SWALLOWED_EXCEPTION = "swallowed_exception"
    TEST_SABOTAGE = "test_sabotage"
    MOVED_SECRET = "moved_secret"
