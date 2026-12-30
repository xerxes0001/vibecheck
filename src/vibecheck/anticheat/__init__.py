"""Anti-cheat detectors used by verify mode."""

from __future__ import annotations

from vibecheck.anticheat.common import ADJACENCY_LINES, MAX_SNIPPET_CHARS
from vibecheck.anticheat.models import AntiCheatEvent
from vibecheck.anticheat.sabotage import detect_test_sabotage
from vibecheck.anticheat.secrets import detect_moved_secrets
from vibecheck.anticheat.suppressions import detect_suppressions
from vibecheck.anticheat.swallowed import detect_swallowed_exceptions

__all__ = [
    "ADJACENCY_LINES",
    "MAX_SNIPPET_CHARS",
    "AntiCheatEvent",
    "detect_moved_secrets",
    "detect_suppressions",
    "detect_swallowed_exceptions",
    "detect_test_sabotage",
]
