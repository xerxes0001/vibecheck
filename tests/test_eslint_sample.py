"""Offline scan checks for the bundled clean React + Vite + TypeScript sample."""

from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest

from vibecheck.config import load_config
from vibecheck.engine import run_scan
from vibecheck.models import ScannerState, Severity
from vibecheck.runners.base import resolve_binary
from vibecheck.runners.eslint import EslintRunner, _typescript_parser_path

SAMPLE = Path(__file__).resolve().parents[1] / "samples" / "clean_react_vite_ts"


def _offline_scan():
    config = dataclasses.replace(load_config(SAMPLE), offline=True, cache_enabled=False)
    return run_scan(SAMPLE, config=config)


def test_sample_contains_the_expected_project_files():
    for relative in (
        "package.json",
        "tsconfig.json",
        "vite.config.ts",
        "index.html",
        ".env.example",
        "src/main.tsx",
        "src/App.tsx",
        "src/components/Counter.tsx",
        "src/hooks/useLocalStorage.ts",
        "public/sw.js",
    ):
        assert (SAMPLE / relative).is_file(), relative


def test_clean_sample_scan_has_no_parse_errors_or_undefined_names():
    report = _offline_scan()

    offending = [
        finding
        for finding in report.findings
        if finding.rule in {"parse-error", "no-undef"}
    ]
    assert offending == []


def test_clean_sample_scan_has_no_fix_now_findings():
    report = _offline_scan()

    fix_now = [
        finding for finding in report.findings if finding.severity is Severity.FIX_NOW
    ]
    assert fix_now == []


def test_clean_sample_eslint_runner_reports_no_findings_when_installed():
    if resolve_binary("eslint") is None:
        pytest.skip("eslint is not installed")

    result = EslintRunner().run_with_status(SAMPLE)

    assert result.status is ScannerState.RAN
    assert result.findings == ()
    if _typescript_parser_path(resolve_binary("eslint")) is None:
        assert "TypeScript" in result.reason
    else:
        assert "TypeScript" not in result.reason
