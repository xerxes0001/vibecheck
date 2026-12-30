"""Configuration precedence and loading orchestration."""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType

from vibecheck._config_defaults import (
    ConfigError,
    ScanOverrides,
    VibeCheckConfig,
)
from vibecheck._config_overrides import _has_value_overrides
from vibecheck._config_toml import (
    _ENV_KEYS,
    _apply_toml,
    _expect_bool,
    _expect_int,
    _expect_positive_float,
    _expect_str_list,
    _load_toml,
    _parse_env_bool,
    _parse_fail_on,
)
from vibecheck.models import Severity


def load_config(
    root: Path,
    *,
    overrides: ScanOverrides | None = None,
    env: Mapping[str, str] | None = None,
) -> VibeCheckConfig:
    """Load configuration for *root* with the documented precedence."""
    root_path = Path(root)
    overrides = overrides or ScanOverrides()
    env_map = dict(os.environ if env is None else env)

    settings: dict[str, object] = {
        "schema_version": 1,
        "offline": False,
        "fail_on": Severity.FIX_NOW,
        "concurrency": 4,
        "runner_timeout_seconds": 120.0,
        "scan_timeout_seconds": 600.0,
        "max_files": 50_000,
        "max_file_bytes": 1_048_576,
        "max_total_file_bytes": 104_857_600,
        "max_scanner_output_bytes": 10_485_760,
        "include": (),
        "exclude": (),
        "disabled_rules": frozenset(),
        "rule_overrides": {},
        "trusted_packages": (),
        "cache_enabled": True,
        "cache_dir": None,
        "ai_max_files": 20,
        "ai_timeout_seconds": 60.0,
    }

    applied: list[str] = []

    config_path: Path | None = None
    explicit = False
    if overrides.config_path is not None:
        config_path = Path(overrides.config_path)
        explicit = True
    elif "VIBECHECK_CONFIG" in env_map:
        raw_path = env_map["VIBECHECK_CONFIG"].strip()
        if raw_path:
            config_path = Path(raw_path)
            explicit = True
    else:
        candidate = root_path / "vibecheck.toml"
        if candidate.is_file():
            config_path = candidate

    if config_path is not None:
        if not config_path.is_file():
            if explicit:
                raise ConfigError(f"config file not found: {config_path}")
        else:
            _apply_toml(settings, _load_toml(config_path), implicit=not explicit)
            applied.append("toml")

    present_env = [key for key in _ENV_KEYS if key in env_map]
    if present_env:
        applied.append("env")
        if "VIBECHECK_OFFLINE" in env_map:
            settings["offline"] = _parse_env_bool(
                env_map["VIBECHECK_OFFLINE"], "VIBECHECK_OFFLINE"
            )
        if "VIBECHECK_FAIL_ON" in env_map:
            settings["fail_on"] = _parse_fail_on(
                env_map["VIBECHECK_FAIL_ON"], "VIBECHECK_FAIL_ON"
            )
        if "VIBECHECK_CACHE" in env_map:
            settings["cache_enabled"] = _parse_env_bool(
                env_map["VIBECHECK_CACHE"], "VIBECHECK_CACHE"
            )
        if "VIBECHECK_CACHE_DIR" in env_map:
            directory = env_map["VIBECHECK_CACHE_DIR"].strip()
            settings["cache_dir"] = Path(directory) if directory else None
        if "VIBECHECK_CONCURRENCY" in env_map:
            raw_concurrency = env_map["VIBECHECK_CONCURRENCY"].strip()
            try:
                concurrency_value = int(raw_concurrency)
            except ValueError as error:
                raise ConfigError("VIBECHECK_CONCURRENCY must be an integer") from error
            settings["concurrency"] = _expect_int(
                concurrency_value,
                "VIBECHECK_CONCURRENCY",
                minimum=1,
                maximum=64,
            )

    if _has_value_overrides(overrides):
        applied.append("cli")
        if overrides.offline is not None:
            settings["offline"] = _expect_bool(overrides.offline, "offline")
        if overrides.fail_on is not None:
            if isinstance(overrides.fail_on, Severity):
                settings["fail_on"] = overrides.fail_on
            else:
                raise ConfigError("fail_on must be a Severity or None")
        if overrides.include is not None:
            settings["include"] = _expect_str_list(list(overrides.include), "include")
        if overrides.exclude is not None:
            extra = _expect_str_list(list(overrides.exclude), "exclude")
            settings["exclude"] = tuple(settings["exclude"]) + extra  # type: ignore[arg-type]
        if overrides.no_cache:
            settings["cache_enabled"] = False
        if overrides.concurrency is not None:
            settings["concurrency"] = _expect_int(
                overrides.concurrency, "concurrency", minimum=1, maximum=64
            )
        if overrides.runner_timeout_seconds is not None:
            settings["runner_timeout_seconds"] = _expect_positive_float(
                overrides.runner_timeout_seconds,
                "runner_timeout_seconds",
                maximum=3600.0,
            )
        if overrides.ai_max_files is not None:
            settings["ai_max_files"] = _expect_int(
                overrides.ai_max_files, "ai_max_files", minimum=0
            )

    sources = tuple(reversed(applied)) + ("defaults",)
    rule_overrides = MappingProxyType(dict(settings["rule_overrides"]))  # type: ignore[arg-type]
    return VibeCheckConfig(
        schema_version=int(settings["schema_version"]),  # type: ignore[arg-type]
        offline=bool(settings["offline"]),
        fail_on=settings["fail_on"],  # type: ignore[arg-type]
        concurrency=int(settings["concurrency"]),  # type: ignore[arg-type]
        runner_timeout_seconds=float(settings["runner_timeout_seconds"]),  # type: ignore[arg-type]
        scan_timeout_seconds=float(settings["scan_timeout_seconds"]),  # type: ignore[arg-type]
        max_files=int(settings["max_files"]),  # type: ignore[arg-type]
        max_file_bytes=int(settings["max_file_bytes"]),  # type: ignore[arg-type]
        max_total_file_bytes=int(settings["max_total_file_bytes"]),  # type: ignore[arg-type]
        max_scanner_output_bytes=int(settings["max_scanner_output_bytes"]),  # type: ignore[arg-type]
        include=tuple(settings["include"]),  # type: ignore[arg-type]
        exclude=tuple(settings["exclude"]),  # type: ignore[arg-type]
        disabled_rules=frozenset(settings["disabled_rules"]),  # type: ignore[arg-type]
        rule_overrides=rule_overrides,
        trusted_packages=tuple(settings["trusted_packages"]),  # type: ignore[arg-type]
        cache_enabled=bool(settings["cache_enabled"]),
        cache_dir=settings["cache_dir"],  # type: ignore[arg-type]
        ai_max_files=int(settings["ai_max_files"]),  # type: ignore[arg-type]
        ai_timeout_seconds=float(settings["ai_timeout_seconds"]),  # type: ignore[arg-type]
        sources=sources,
    )
