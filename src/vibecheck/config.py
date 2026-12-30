"""Validated configuration loading with explicit precedence."""

from __future__ import annotations

from vibecheck._config_defaults import (
    ConfigError,
    RuleOverride,
    ScanOverrides,
    VibeCheckConfig,
    apply_rule_config,
)
from vibecheck._config_load import load_config

__all__ = [
    "ConfigError",
    "RuleOverride",
    "ScanOverrides",
    "VibeCheckConfig",
    "apply_rule_config",
    "load_config",
]
