"""Tests for validated configuration loading and precedence."""

from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest

from vibecheck.config import (
    ConfigError,
    RuleOverride,
    ScanOverrides,
    VibeCheckConfig,
    load_config,
)
from vibecheck.models import Confidence, Severity

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "core"
GOOD_TOML = FIXTURES / "vibecheck.toml"
BAD_TOML = FIXTURES / "bad-config.toml"


def write_config(root: Path, text: str) -> Path:
    path = root / "vibecheck.toml"
    path.write_text(text, encoding="utf-8")
    return path


def test_defaults_match_the_frozen_contract(tmp_path):
    config = load_config(tmp_path)

    assert isinstance(config, VibeCheckConfig)
    assert config.concurrency == 4
    assert config.max_file_bytes == 1_048_576
    assert config.fail_on is Severity.FIX_NOW
    assert config.offline is False
    assert config.cache_enabled is True
    assert config.cache_dir is None
    assert config.include == ()
    assert config.exclude == ()
    assert config.disabled_rules == frozenset()
    assert config.trusted_packages == ()
    assert config.ai_max_files == 20
    assert config.sources == ("defaults",)


def test_cli_beats_env_beats_toml_beats_defaults(tmp_path):
    write_config(
        tmp_path,
        "schema_version = 1\n[scan]\nconcurrency = 2\noffline = true\nfail_on = \"fix_soon\"\n",
    )
    env = {"VIBECHECK_CONCURRENCY": "3", "VIBECHECK_OFFLINE": "false"}
    overrides = ScanOverrides(concurrency=9, offline=True)

    config = load_config(tmp_path, overrides=overrides, env=env)

    assert config.concurrency == 9
    assert config.offline is True
    assert config.fail_on is Severity.FIX_SOON
    assert config.sources == ("cli", "env", "toml", "defaults")


def test_env_overrides_toml_values(tmp_path):
    write_config(tmp_path, "schema_version = 1\n[scan]\nfail_on = \"fix_soon\"\n")
    config = load_config(tmp_path, env={"VIBECHECK_FAIL_ON": "minor"})

    assert config.fail_on is Severity.MINOR
    assert config.sources == ("env", "toml", "defaults")


def test_toml_fixture_loads_every_section(tmp_path):
    config = load_config(tmp_path, overrides=ScanOverrides(config_path=GOOD_TOML))

    assert config.offline is True
    assert config.fail_on is Severity.FIX_SOON
    assert config.concurrency == 2
    assert config.runner_timeout_seconds == 30.0
    assert config.scan_timeout_seconds == 300.0
    assert config.max_files == 500
    assert config.max_file_bytes == 2048
    assert config.max_total_file_bytes == 4096
    assert config.max_scanner_output_bytes == 8192
    assert config.include == ("src/**", "tests/**")
    assert config.exclude == ("generated/**",)
    assert config.ai_max_files == 5
    assert config.ai_timeout_seconds == 15.0
    assert config.trusted_packages == ("acme-*",)
    assert config.disabled_rules == frozenset({"vibecheck.quality.placeholder"})
    assert config.sources == ("toml", "defaults")


def test_nested_rule_override_is_parsed(tmp_path):
    config = load_config(tmp_path, overrides=ScanOverrides(config_path=GOOD_TOML))
    override = config.rule_overrides["vibecheck.auth.insecure-cookie"]

    assert override == RuleOverride(
        enabled=True, severity=Severity.FIX_SOON, confidence=Confidence.HIGH
    )


def test_rule_can_be_disabled(tmp_path):
    config = load_config(tmp_path, overrides=ScanOverrides(config_path=GOOD_TOML))

    assert "vibecheck.quality.placeholder" in config.disabled_rules


def test_include_is_replaced_by_cli_values(tmp_path):
    write_config(tmp_path, "schema_version = 1\n[scan]\ninclude = [\"src/**\"]\n")
    config = load_config(
        tmp_path, overrides=ScanOverrides(include=("tests/**", "scripts/**"))
    )

    assert config.include == ("tests/**", "scripts/**")


def test_cli_exclude_appends_to_toml_exclude(tmp_path):
    write_config(tmp_path, "schema_version = 1\n[scan]\nexclude = [\"generated/**\"]\n")
    config = load_config(tmp_path, overrides=ScanOverrides(exclude=("tmp/**",)))

    assert config.exclude == ("generated/**", "tmp/**")


def test_fail_on_none_maps_to_none(tmp_path):
    write_config(tmp_path, "schema_version = 1\n[scan]\nfail_on = \"none\"\n")

    assert load_config(tmp_path).fail_on is None


def test_env_fail_on_none_maps_to_none(tmp_path):
    assert load_config(tmp_path, env={"VIBECHECK_FAIL_ON": "none"}).fail_on is None


def test_unknown_key_is_rejected(tmp_path):
    with pytest.raises(ConfigError):
        load_config(tmp_path, overrides=ScanOverrides(config_path=BAD_TOML))


def test_unknown_top_level_key_is_rejected(tmp_path):
    path = write_config(tmp_path, "schema_version = 1\nmystery = true\n")

    with pytest.raises(ConfigError):
        load_config(tmp_path, overrides=ScanOverrides(config_path=path))


def test_malformed_toml_is_rejected(tmp_path):
    path = write_config(tmp_path, "schema_version = [\n")

    with pytest.raises(ConfigError):
        load_config(tmp_path, overrides=ScanOverrides(config_path=path))


def test_missing_explicit_config_is_an_error(tmp_path):
    with pytest.raises(ConfigError):
        load_config(
            tmp_path, overrides=ScanOverrides(config_path=tmp_path / "missing.toml")
        )


def test_unknown_canonical_rule_is_rejected(tmp_path):
    write_config(
        tmp_path,
        "schema_version = 1\n[rules.\"vibecheck.does.not-exist\"]\nenabled = true\n",
    )

    with pytest.raises(ConfigError):
        load_config(tmp_path)


def test_concurrency_out_of_range_is_rejected(tmp_path):
    for value in (0, 65, -1):
        with pytest.raises(ConfigError):
            load_config(tmp_path, overrides=ScanOverrides(concurrency=value))


def test_timeouts_must_be_positive(tmp_path):
    for value in (0.0, -1.0):
        with pytest.raises(ConfigError):
            load_config(tmp_path, overrides=ScanOverrides(runner_timeout_seconds=value))


def test_negative_limits_are_rejected(tmp_path):
    path = write_config(tmp_path, "schema_version = 1\n[scan]\nmax_files = -1\n")

    with pytest.raises(ConfigError):
        load_config(tmp_path, overrides=ScanOverrides(config_path=path))


def test_invalid_env_boolean_is_rejected(tmp_path):
    with pytest.raises(ConfigError):
        load_config(tmp_path, env={"VIBECHECK_OFFLINE": "maybe"})


def test_invalid_env_concurrency_is_rejected(tmp_path):
    with pytest.raises(ConfigError):
        load_config(tmp_path, env={"VIBECHECK_CONCURRENCY": "lots"})


def test_env_config_path_is_used(tmp_path):
    config = load_config(tmp_path, env={"VIBECHECK_CONFIG": str(GOOD_TOML)})

    assert config.concurrency == 2
    assert "env" in config.sources


def test_no_cache_override_disables_cache(tmp_path):
    config = load_config(tmp_path, overrides=ScanOverrides(no_cache=True))

    assert config.cache_enabled is False


def test_cache_dir_is_resolved_from_string(tmp_path):
    cache = tmp_path / "somewhere"
    config_file = write_config(
        tmp_path,
        f"schema_version = 1\n[scan]\ncache_dir = \"{cache.as_posix()}\"\n",
    )
    config = load_config(
        tmp_path, overrides=ScanOverrides(config_path=config_file)
    )

    assert config.cache_dir == cache


def test_cache_env_values(tmp_path):
    config = load_config(
        tmp_path,
        env={
            "VIBECHECK_CACHE": "0",
            "VIBECHECK_CACHE_DIR": str(tmp_path / "cache"),
        },
    )

    assert config.cache_enabled is False
    assert config.cache_dir == tmp_path / "cache"


def test_schema_version_must_be_one(tmp_path):
    write_config(tmp_path, "schema_version = 2\n")

    with pytest.raises(ConfigError):
        load_config(tmp_path)


def test_boolean_values_must_be_booleans_in_toml(tmp_path):
    write_config(tmp_path, "schema_version = 1\n[scan]\noffline = \"yes\"\n")

    with pytest.raises(ConfigError):
        load_config(tmp_path)


def test_boolean_env_accepts_true_false_one_zero(tmp_path):
    for raw, expected in (("TRUE", True), ("false", False), ("1", True), ("0", False)):
        config = load_config(tmp_path, env={"VIBECHECK_OFFLINE": raw})
        assert config.offline is expected


def test_target_config_cannot_raise_safety_limits(tmp_path):
    write_config(tmp_path, "schema_version = 1\n[scan]\nmax_file_bytes = 4194304\n")

    with pytest.raises(ConfigError):
        load_config(tmp_path)


def test_safety_limits_have_hard_ceilings(tmp_path):
    for key, value in (
        ("max_files", 10**9),
        ("max_file_bytes", 10**12),
        ("max_total_file_bytes", 10**18),
        ("max_scanner_output_bytes", 10**12),
    ):
        path = write_config(
            tmp_path, f"schema_version = 1\n[scan]\n{key} = {value}\n"
        )
        with pytest.raises(ConfigError):
            load_config(tmp_path, overrides=ScanOverrides(config_path=path))


def test_explicit_config_may_lower_limits_freely(tmp_path):
    path = write_config(
        tmp_path,
        "schema_version = 1\n[scan]\nmax_files = 10\nmax_file_bytes = 1024\n",
    )

    config = load_config(tmp_path, overrides=ScanOverrides(config_path=path))

    assert config.max_files == 10
    assert config.max_file_bytes == 1024


def test_oversized_config_file_is_rejected(tmp_path):
    path = write_config(
        tmp_path,
        "schema_version = 1\n[scan]\ninclude = [\"" + "x" * 300_000 + "\"]\n",
    )

    with pytest.raises(ConfigError):
        load_config(tmp_path, overrides=ScanOverrides(config_path=path))


def test_timeouts_have_hard_ceilings(tmp_path):
    path = write_config(
        tmp_path, "schema_version = 1\n[scan]\nscan_timeout_seconds = 1e12\n"
    )

    with pytest.raises(ConfigError):
        load_config(tmp_path, overrides=ScanOverrides(config_path=path))


def test_rule_overrides_uses_a_default_factory_for_python_311():
    field = next(
        item for item in dataclasses.fields(VibeCheckConfig) if item.name == "rule_overrides"
    )

    assert field.default is dataclasses.MISSING
    assert field.default_factory is not dataclasses.MISSING
    assert VibeCheckConfig().rule_overrides == {}
