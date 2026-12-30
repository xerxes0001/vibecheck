"""Verification classification and anti-cheat assembly."""

from __future__ import annotations

from vibecheck._verify_classify import _synthetic_finding, classify_verification
from vibecheck._verify_runner import run_verify_command
from vibecheck.rules import get_rule

__all__ = ["_synthetic_finding", "classify_verification", "get_rule", "run_verify_command"]
