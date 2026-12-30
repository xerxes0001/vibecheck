"""CLI/environment override detection."""

from __future__ import annotations

from vibecheck._config_defaults import ScanOverrides


def _has_value_overrides(overrides: ScanOverrides) -> bool:
    return any(
        (
            overrides.offline is not None,
            overrides.fail_on is not None,
            overrides.include is not None,
            overrides.exclude is not None,
            overrides.no_cache,
            overrides.concurrency is not None,
            overrides.runner_timeout_seconds is not None,
            overrides.ai_max_files is not None,
        )
    )
