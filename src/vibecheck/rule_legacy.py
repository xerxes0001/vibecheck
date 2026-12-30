"""Compatibility ordering data for finding source tools."""

from __future__ import annotations

from vibecheck.models import Confidence

# Source priority for duplicate groups, highest first (architecture §6.6).
SOURCE_PRIORITY: dict[str, int] = {
    "vibecheck": 500,
    "gitleaks": 450,
    "semgrep": 400,
    "bandit": 350,
    "pip-audit": 350,
    "npm-audit": 350,
    "ruff": 300,
    "eslint": 300,
    "ai": 100,
}
UNKNOWN_SOURCE_PRIORITY = 50

CONFIDENCE_RANK: dict[Confidence, int] = {
    Confidence.HIGH: 3,
    Confidence.MEDIUM: 2,
    Confidence.LOW: 1,
}


def source_priority(tool: str) -> int:
    """Return the merge priority for a finding's source tool."""
    return SOURCE_PRIORITY.get(
        (tool or "").strip().lower(), UNKNOWN_SOURCE_PRIORITY
    )
