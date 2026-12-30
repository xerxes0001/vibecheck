"""Tests for the offline scanner doctor."""

from __future__ import annotations

import json
import platform
import socket
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
from click.testing import CliRunner

from vibecheck import doctor
from vibecheck.cli import main
from vibecheck.config import VibeCheckConfig
from vibecheck.doctor import (
    EXTERNAL_SCANNER_NAMES,
    collect_doctor_report,
    doctor_to_json,
    render_doctor,
)
from vibecheck.rules import rule_ids

ALL_NAMES = set(EXTERNAL_SCANNER_NAMES) | {"npm"}
FIXTURE = Path(__file__).resolve().parent / "fixtures" / "report" / "doctor-missing.json"


@pytest.fixture
def missing_binaries(monkeypatch):
    monkeypatch.setattr(doctor, "_resolve_binary", lambda _binary: None)
    monkeypatch.setattr(doctor, "_probe_version", lambda *_args: None)


def scanner_named(report, name: str):
    return next(item for item in report.scanners if item.name == name)


def test_doctor_lists_all_seven_external_tools_plus_npm(missing_binaries, tmp_path):
    report = collect_doctor_report(tmp_path, VibeCheckConfig())

    assert {item.name for item in report.scanners} == ALL_NAMES
    assert all(item.installed is False for item in report.scanners)
    assert report.summary.total == len(ALL_NAMES)
    assert report.summary.missing == len(ALL_NAMES)
    assert report.summary.installed == 0


def test_installed_versions_are_probed_without_a_shell_and_bounded(monkeypatch, tmp_path):
    monkeypatch.setattr(doctor, "_resolve_binary", lambda binary: f"/opt/tools/{binary}")
    calls: list[tuple[list[str], dict[str, object]]] = []

    def fake_run(argv, **kwargs):
        calls.append((list(argv), kwargs))
        name = Path(argv[0]).name
        return subprocess.CompletedProcess(
            argv,
            0,
            stdout=f"{name} 1.2.3\nsecond line that must be ignored\n",
            stderr="",
        )

    monkeypatch.setattr(doctor.subprocess, "run", fake_run)

    report = collect_doctor_report(tmp_path, VibeCheckConfig())

    assert all(item.installed for item in report.scanners)
    assert scanner_named(report, "ruff").version == "ruff 1.2.3"
    assert scanner_named(report, "npm").version == "npm 1.2.3"
    assert calls
    for _argv, kwargs in calls:
        assert kwargs["timeout"] == 2.0
        assert kwargs["shell"] is False


def test_version_output_is_cleaned_and_truncated(monkeypatch, tmp_path):
    monkeypatch.setattr(doctor, "_resolve_binary", lambda binary: binary)
    noisy = "\x1b[31m" + ("v" * 200) + "\x07\nversion 9\n"
    monkeypatch.setattr(
        doctor.subprocess,
        "run",
        lambda argv, **kwargs: subprocess.CompletedProcess(argv, 0, stdout=noisy, stderr=""),
    )

    report = collect_doctor_report(tmp_path, VibeCheckConfig())

    for item in report.scanners:
        assert item.version is not None
        assert len(item.version) <= 40
        assert "\n" not in item.version
        assert "\x1b" not in item.version
        assert "\x07" not in item.version


def test_version_probe_times_out_after_two_seconds(monkeypatch, tmp_path):
    monkeypatch.setattr(doctor, "_resolve_binary", lambda binary: binary)
    seen_timeouts: list[float] = []

    def raise_timeout(argv, **kwargs):
        seen_timeouts.append(kwargs["timeout"])
        raise subprocess.TimeoutExpired(argv, kwargs["timeout"])

    monkeypatch.setattr(doctor.subprocess, "run", raise_timeout)

    report = collect_doctor_report(tmp_path, VibeCheckConfig())

    assert seen_timeouts
    assert set(seen_timeouts) == {2.0}
    assert all(item.installed for item in report.scanners)
    assert all(item.version is None for item in report.scanners)


def test_probe_errors_are_redacted_from_the_report(monkeypatch, tmp_path):
    marker = "/home/alice/.secret/bin/ruff"
    monkeypatch.setattr(doctor, "_resolve_binary", lambda binary: marker)

    def explode(argv, **kwargs):
        raise OSError(f"cannot run {argv[0]}: permission denied for AKIAIOSFODNN7EXAMPLE")

    monkeypatch.setattr(doctor.subprocess, "run", explode)

    text = doctor_to_json(collect_doctor_report(tmp_path, VibeCheckConfig()))

    assert marker not in text
    assert "AKIAIOSFODNN7EXAMPLE" not in text
    assert "permission denied" not in text


def test_missing_tools_map_to_concrete_fallback_rule_ids(missing_binaries, tmp_path):
    report = collect_doctor_report(tmp_path, VibeCheckConfig())
    known = set(rule_ids())

    for item in report.scanners:
        assert item.fallback_rule_ids, item.name
        assert set(item.fallback_rule_ids) <= known, item.name

    assert report.scanners[0].fallback_rule_ids
    assert "vibecheck.secrets.hardcoded" in scanner_named(report, "gitleaks").fallback_rule_ids
    assert (
        "vibecheck.supply-chain.typosquat" in scanner_named(report, "npm-audit").fallback_rule_ids
    )


@pytest.mark.parametrize(
    ("system", "os_name"),
    [("Linux", "linux"), ("Darwin", "macos"), ("Windows", "windows")],
)
def test_install_commands_are_os_specific(monkeypatch, missing_binaries, tmp_path, system, os_name):
    monkeypatch.setattr(platform, "system", lambda: system)

    report = collect_doctor_report(tmp_path, VibeCheckConfig())

    assert report.platform == os_name
    for item in report.scanners:
        assert {hint.os for hint in item.install_hints} == {"linux", "macos", "windows"}
        expected = next(hint.command for hint in item.install_hints if hint.os == os_name)
        assert item.install_command == expected
        assert item.install_command.strip()

    if os_name == "macos":
        assert scanner_named(report, "ruff").install_command.startswith("brew install")
        assert scanner_named(report, "npm").install_command.startswith("brew install")
    if os_name == "windows":
        assert "winget install" in scanner_named(report, "ruff").install_command
        assert "winget install" in scanner_named(report, "npm").install_command
    if os_name == "linux":
        assert scanner_named(report, "ruff").install_command.startswith("pipx install")
        assert "node" in scanner_named(report, "npm").install_command


def test_doctor_reports_configured_limits(missing_binaries, tmp_path):
    config = VibeCheckConfig(
        concurrency=2,
        runner_timeout_seconds=7.5,
        scan_timeout_seconds=99.0,
        max_files=1234,
        max_file_bytes=2048,
        max_total_file_bytes=4096,
        max_scanner_output_bytes=8192,
        ai_max_files=3,
        cache_enabled=False,
    )

    report = collect_doctor_report(tmp_path, config)

    assert report.limits.concurrency == 2
    assert report.limits.runner_timeout_seconds == 7.5
    assert report.limits.scan_timeout_seconds == 99.0
    assert report.limits.max_files == 1234
    assert report.limits.max_file_bytes == 2048
    assert report.limits.max_total_file_bytes == 4096
    assert report.limits.max_scanner_output_bytes == 8192
    assert report.limits.ai_max_files == 3
    assert report.limits.cache_enabled is False


def test_doctor_never_opens_a_network_connection(monkeypatch, missing_binaries, tmp_path):
    def forbidden(*args, **kwargs):
        raise AssertionError("doctor attempted a network connection")

    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)

    report = collect_doctor_report(tmp_path, VibeCheckConfig())

    assert report.offline is True
    assert len(report.scanners) == len(ALL_NAMES)


def test_doctor_json_is_valid_schema_versioned_and_key_stable(missing_binaries, tmp_path):
    report = collect_doctor_report(tmp_path, VibeCheckConfig())

    first = doctor_to_json(report)
    second = doctor_to_json(collect_doctor_report(tmp_path, VibeCheckConfig()))
    payload = json.loads(first)

    assert first == second
    assert payload["schema_version"] == "2.0"
    assert payload["offline"] is True
    assert [item["name"] for item in payload["scanners"]] == [item.name for item in report.scanners]
    assert payload["summary"] == {
        "installed": 0,
        "missing": len(ALL_NAMES),
        "total": len(ALL_NAMES),
    }
    assert payload["limits"]["max_files"] == VibeCheckConfig().max_files


def test_missing_tools_fixture_matches_the_serialized_shape(monkeypatch, tmp_path):
    monkeypatch.setattr(doctor, "_resolve_binary", lambda _binary: None)
    monkeypatch.setattr(doctor, "_probe_version", lambda *_args: None)
    monkeypatch.setattr(platform, "system", lambda: "Linux")

    report = collect_doctor_report(tmp_path, VibeCheckConfig())
    expected = json.loads(FIXTURE.read_text(encoding="utf-8"))

    assert json.loads(doctor_to_json(report)) == expected


def test_doctor_cli_json_uses_the_doctor_report(missing_binaries, tmp_path):
    runner = CliRunner()
    with runner.isolated_filesystem(temp_dir=tmp_path):
        result = runner.invoke(main, ["doctor", "--json"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["schema_version"] == "2.0"
    assert {item["name"] for item in payload["scanners"]} == ALL_NAMES


def test_doctor_counts_shared_fallbacks_once(monkeypatch, tmp_path):
    # npm and npm-audit use the same executable and overlap with pip-audit.
    monkeypatch.setattr(
        doctor, "_resolve_binary", lambda name: None if name in {"npm", "pip-audit"} else name
    )
    monkeypatch.setattr(doctor, "_probe_version", lambda *_: "1.0")
    report = collect_doctor_report(tmp_path, VibeCheckConfig())
    for compact in (True, False):
        assert "Built-in fallbacks: 4\n" in render_doctor(report, compact=compact)


def test_failed_version_command_is_not_reported_as_a_version(monkeypatch, tmp_path):
    monkeypatch.setattr(doctor, "_resolve_binary", lambda name: name)
    monkeypatch.setattr(
        doctor.subprocess, "run",
        lambda argv, **kwargs: subprocess.CompletedProcess(argv, 1, "", "failed to load"),
    )
    report = collect_doctor_report(tmp_path, VibeCheckConfig())
    text = render_doctor(report)
    assert "failed to load" not in text
    assert "version unavailable" in text
    assert "Built-in fallbacks: 0" in text
    assert "Missing (optional)" not in text


def test_doctor_mobile_layout_and_overrides(missing_binaries, monkeypatch, tmp_path):
    runner = CliRunner(env={"COLUMNS": "38"})
    with runner.isolated_filesystem(temp_dir=tmp_path):
        redirected = runner.invoke(main, ["doctor"])
        compact = runner.invoke(main, ["doctor", "--compact"])
        tty = SimpleNamespace(isatty=lambda: True)
        monkeypatch.setattr("vibecheck.cli_admin.sys", SimpleNamespace(stdout=tty))
        automatic = runner.invoke(main, ["doctor"])
        full = runner.invoke(main, ["doctor", "--full"])
        machine = runner.invoke(main, ["doctor", "--compact", "--json"])
    for result in (redirected, compact, automatic, full, machine):
        assert result.exit_code == 0, result.output
    assert automatic.output == compact.output
    assert max(map(len, compact.output.splitlines())) <= 38
    assert "vibecheck doctor --full" in compact.output
    assert redirected.output == full.output
    assert "Limits:" in full.output and "Limits:" not in compact.output
    assert json.loads(machine.output)["schema_version"] == "2.0"
