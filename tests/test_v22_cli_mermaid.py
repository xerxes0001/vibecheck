"""Wave 1 CLI tests for map Mermaid overrides and monkeypatch seams."""

from __future__ import annotations

from pathlib import Path

from click.testing import CliRunner

from vibecheck.cli import main


def test_map_help_exposes_mermaid_max_nodes() -> None:
    result = CliRunner().invoke(main, ["map", "--help"])

    assert result.exit_code == 0
    assert "--mermaid-max-nodes" in result.output


def test_cli_keeps_monkeypatch_seams() -> None:
    from vibecheck import cli

    assert callable(cli._is_inside)
    assert callable(cli._is_interactive_tty)
    assert callable(cli._exit_code_for)
    assert callable(cli.run_scan)
    assert len(Path("src/vibecheck/cli.py").read_text(encoding="utf-8").splitlines()) < 200
