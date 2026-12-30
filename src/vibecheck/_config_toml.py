"""TOML schema validation and parsing."""

from __future__ import annotations

import math
import tomllib
from collections.abc import Mapping
from pathlib import Path

from vibecheck._config_defaults import (
    _LIMIT_CEILINGS,
    _LIMIT_DEFAULTS,
    _MAX_CONFIG_BYTES,
    ConfigError,
    RuleOverride,
)
from vibecheck.models import Confidence, Severity
from vibecheck.rules import is_known_rule

_TOP_KEYS = frozenset({"schema_version", "scan", "ai", "packages", "rules"})
_SCAN_KEYS = frozenset(
    {
        "offline",
        "fail_on",
        "concurrency",
        "runner_timeout_seconds",
        "scan_timeout_seconds",
        "max_files",
        "max_file_bytes",
        "max_total_file_bytes",
        "max_scanner_output_bytes",
        "include",
        "exclude",
        "cache",
        "cache_dir",
    }
)
_AI_KEYS = frozenset({"max_files", "timeout_seconds"})
_PACKAGES_KEYS = frozenset({"trusted"})
_RULE_OVERRIDE_KEYS = frozenset({"enabled", "severity", "confidence"})

_ENV_KEYS = (
    "VIBECHECK_OFFLINE",
    "VIBECHECK_FAIL_ON",
    "VIBECHECK_CACHE",
    "VIBECHECK_CACHE_DIR",
    "VIBECHECK_CONCURRENCY",
    "VIBECHECK_CONFIG",
)

_FAIL_ON_VALUES: dict[str, Severity | None] = {
    "fix_now": Severity.FIX_NOW,
    "fix_soon": Severity.FIX_SOON,
    "minor": Severity.MINOR,
    "none": None,
}
_RULE_SEVERITIES = {
    "fix_now": Severity.FIX_NOW,
    "fix_soon": Severity.FIX_SOON,
    "minor": Severity.MINOR,
}
_CONFIDENCE_VALUES = {item.value: item for item in Confidence}


def _expect_bool(value: object, where: str) -> bool:
    if isinstance(value, bool):
        return value
    raise ConfigError(f"{where} must be true or false")


def _expect_int(
    value: object,
    where: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{where} must be an integer")
    if minimum is not None and value < minimum:
        raise ConfigError(f"{where} must be at least {minimum}")
    if maximum is not None and value > maximum:
        raise ConfigError(f"{where} must be at most {maximum}")
    return value


def _expect_positive_float(
    value: object, where: str, *, maximum: float | None = None
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"{where} must be a number")
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise ConfigError(f"{where} must be greater than 0")
    if maximum is not None and number > maximum:
        raise ConfigError(f"{where} must be at most {maximum:g}")
    return number


def _expect_str(value: object, where: str) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"{where} must be a string")
    return value


def _expect_str_list(value: object, where: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise ConfigError(f"{where} must be a list of strings")
    items: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise ConfigError(f"{where} must be a list of strings")
        items.append(item)
    return tuple(items)


def _parse_env_bool(raw: str, where: str) -> bool:
    lowered = raw.strip().lower()
    if lowered in {"true", "1"}:
        return True
    if lowered in {"false", "0"}:
        return False
    raise ConfigError(f"{where} must be true, false, 1, or 0")


def _parse_fail_on(raw: object, where: str) -> Severity | None:
    if isinstance(raw, str):
        value = _FAIL_ON_VALUES.get(raw.strip().lower(), "__missing__")
        if value != "__missing__":
            return value
    raise ConfigError(f"{where} must be one of fix_now, fix_soon, minor, none")


def _parse_rule_override(rule_id: str, data: Mapping[str, object]) -> RuleOverride:
    if not is_known_rule(rule_id):
        raise ConfigError(f"unknown rule in [rules]: {rule_id}")
    unknown = set(data) - _RULE_OVERRIDE_KEYS
    if unknown:
        raise ConfigError(f"unknown key in [rules.{rule_id}]: {min(unknown)}")
    enabled = True
    if "enabled" in data:
        enabled = _expect_bool(data["enabled"], f"rules.{rule_id}.enabled")
    severity: Severity | None = None
    if "severity" in data:
        raw_severity = data["severity"]
        if not isinstance(raw_severity, str) or raw_severity not in _RULE_SEVERITIES:
            raise ConfigError(
                f"rules.{rule_id}.severity must be fix_now, fix_soon, or minor"
            )
        severity = _RULE_SEVERITIES[raw_severity]
    confidence: Confidence | None = None
    if "confidence" in data:
        raw_confidence = data["confidence"]
        if not isinstance(raw_confidence, str) or raw_confidence not in _CONFIDENCE_VALUES:
            raise ConfigError(
                f"rules.{rule_id}.confidence must be high, medium, or low"
            )
        confidence = _CONFIDENCE_VALUES[raw_confidence]
    return RuleOverride(enabled=enabled, severity=severity, confidence=confidence)


def _load_toml(path: Path) -> dict[str, object]:
    try:
        with open(path, "rb") as handle:
            data = handle.read(_MAX_CONFIG_BYTES + 1)
    except OSError as error:
        raise ConfigError(f"could not read config file: {path.name}") from error
    if len(data) > _MAX_CONFIG_BYTES:
        raise ConfigError(f"config file is too large: {path.name}")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ConfigError(f"config file is not valid UTF-8: {path.name}") from error
    try:
        raw = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise ConfigError(f"invalid TOML in config file: {path.name}") from error
    if not isinstance(raw, dict):
        raise ConfigError(f"config file must be a TOML table: {path.name}")
    return raw


def _apply_toml(
    settings: dict[str, object], raw: Mapping[str, object], *, implicit: bool = False
) -> None:
    unknown = set(raw) - _TOP_KEYS
    if unknown:
        raise ConfigError(f"unknown key in config: {min(unknown)}")

    if "schema_version" in raw:
        version = raw["schema_version"]
        if isinstance(version, bool) or version != 1:
            raise ConfigError("schema_version must be 1")
        settings["schema_version"] = 1

    scan = raw.get("scan", {})
    if not isinstance(scan, Mapping):
        raise ConfigError("[scan] must be a table")
    scan_unknown = set(scan) - _SCAN_KEYS
    if scan_unknown:
        raise ConfigError(f"unknown key in [scan]: {min(scan_unknown)}")
    if "offline" in scan:
        settings["offline"] = _expect_bool(scan["offline"], "scan.offline")
    if "fail_on" in scan:
        settings["fail_on"] = _parse_fail_on(scan["fail_on"], "scan.fail_on")
    if "concurrency" in scan:
        settings["concurrency"] = _expect_int(
            scan["concurrency"], "scan.concurrency", minimum=1, maximum=64
        )
    if "runner_timeout_seconds" in scan:
        settings["runner_timeout_seconds"] = _expect_positive_float(
            scan["runner_timeout_seconds"],
            "scan.runner_timeout_seconds",
            maximum=3600.0,
        )
    if "scan_timeout_seconds" in scan:
        settings["scan_timeout_seconds"] = _expect_positive_float(
            scan["scan_timeout_seconds"],
            "scan.scan_timeout_seconds",
            maximum=86_400.0,
        )
    for key, default in _LIMIT_DEFAULTS.items():
        if key in scan:
            value = _expect_int(
                scan[key],
                f"scan.{key}",
                minimum=0,
                maximum=_LIMIT_CEILINGS[key],
            )
            if implicit and value > default:
                raise ConfigError(
                    f"target configuration cannot raise the safety limit scan.{key}"
                )
            settings[key] = value
    if "include" in scan:
        settings["include"] = _expect_str_list(scan["include"], "scan.include")
    if "exclude" in scan:
        settings["exclude"] = _expect_str_list(scan["exclude"], "scan.exclude")
    if "cache" in scan:
        settings["cache_enabled"] = _expect_bool(scan["cache"], "scan.cache")
    if "cache_dir" in scan:
        directory = _expect_str(scan["cache_dir"], "scan.cache_dir")
        if directory and implicit:
            raise ConfigError(
                "cache_dir may only be set by an explicit config, environment, or CLI"
            )
        settings["cache_dir"] = Path(directory) if directory else None

    ai = raw.get("ai", {})
    if not isinstance(ai, Mapping):
        raise ConfigError("[ai] must be a table")
    ai_unknown = set(ai) - _AI_KEYS
    if ai_unknown:
        raise ConfigError(f"unknown key in [ai]: {min(ai_unknown)}")
    if "max_files" in ai:
        settings["ai_max_files"] = _expect_int(
            ai["max_files"], "ai.max_files", minimum=0
        )
    if "timeout_seconds" in ai:
        settings["ai_timeout_seconds"] = _expect_positive_float(
            ai["timeout_seconds"], "ai.timeout_seconds", maximum=600.0
        )

    packages = raw.get("packages", {})
    if not isinstance(packages, Mapping):
        raise ConfigError("[packages] must be a table")
    packages_unknown = set(packages) - _PACKAGES_KEYS
    if packages_unknown:
        raise ConfigError(f"unknown key in [packages]: {min(packages_unknown)}")
    if "trusted" in packages:
        settings["trusted_packages"] = _expect_str_list(
            packages["trusted"], "packages.trusted"
        )

    rules = raw.get("rules", {})
    if not isinstance(rules, Mapping):
        raise ConfigError("[rules] must be a table")
    overrides: dict[str, RuleOverride] = dict(settings["rule_overrides"])  # type: ignore[arg-type]
    disabled = set(settings["disabled_rules"])  # type: ignore[arg-type]
    for key, value in rules.items():
        if key == "disabled":
            items = _expect_str_list(value, "rules.disabled")
            for rule_id in items:
                if not is_known_rule(rule_id):
                    raise ConfigError(f"unknown rule in [rules].disabled: {rule_id}")
                disabled.add(rule_id)
            continue
        if not isinstance(value, Mapping):
            raise ConfigError(f"rules.{key} must be a table")
        overrides[str(key)] = _parse_rule_override(str(key), value)
    settings["rule_overrides"] = overrides
    settings["disabled_rules"] = frozenset(disabled)
