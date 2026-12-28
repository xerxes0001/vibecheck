"""Data models shared across VibeCheck."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Severity(str, Enum):
    """How serious a finding is."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(str, Enum):
    """How sure the tool is that a finding is real."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass
class Finding:
    """A single issue reported by a scanner or built-in check."""

    id: str
    tool: str
    rule: str
    title: str
    severity: Severity
    confidence: Confidence
    file: str | None
    line: int | None
    snippet: str
    plain_explanation: str
    what_could_happen: str
    fix_prompt: str
    # The local model that rewrote plain_explanation, when one did. Empty means
    # the explanation is the template the runner or check wrote itself.
    explained_by: str = ""
