"""Tests for the command line itself: the options it offers and the help it prints."""

from __future__ import annotations

from click.testing import CliRunner

from vibecheck.cli import main


def test_scan_help_lists_every_option():
    result = CliRunner().invoke(main, ["scan", "--help"])

    assert result.exit_code == 0
    for option in ("--no-ai", "--ai-model", "--ollama-url", "--json", "--offline", "--out"):
        assert option in result.output


def test_doctor_prints_every_scanner():
    result = CliRunner().invoke(main, ["doctor"])

    assert result.exit_code == 0
    for scanner in ("ruff", "bandit", "pip-audit", "semgrep", "gitleaks", "eslint", "npm"):
        assert scanner in result.output
