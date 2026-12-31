"""Wave 1 CLI tests for map Mermaid overrides and monkeypatch seams."""

from __future__ import annotations

import re
from pathlib import Path

from click.testing import CliRunner

from vibecheck.cli import main


def test_map_help_exposes_mermaid_max_nodes() -> None:
    result = CliRunner().invoke(main, ["map", "--help"])

    assert result.exit_code == 0
    assert "--mermaid-max-nodes" in result.output
    detail_help = re.search(r"(?ms)^( +)--detail\b.*?(?=^\1--|\Z)", result.output)
    assert detail_help and "mermaid" in detail_help.group().lower()


def test_map_mermaid_max_nodes_overrides_clustered_detail(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("import helper\n", encoding="utf-8")
    (tmp_path / "helper.py").write_text("VALUE = 1\n", encoding="utf-8")
    runner = CliRunner()
    args = [
        "map", str(tmp_path), "--offline", "--no-cache", "--mermaid", "-", "--detail", "clustered",
    ]

    clustered = runner.invoke(main, args)
    assert clustered.exit_code == 0, clustered.output
    assert re.search(r"(?m)^\s*c\d+\[", clustered.stdout)
    assert not re.search(r"(?m)^\s*n\d+\[", clustered.stdout)

    capped = runner.invoke(main, [*args, "--mermaid-max-nodes", "1"])
    assert capped.exit_code == 0, capped.output
    assert not re.search(r"(?m)^\s*c\d+\[", capped.stdout)
    assert len(re.findall(r"(?m)^\s*n\d+\[", capped.stdout)) == 1
    assert "%% nodes omitted: 1" in capped.stdout


def test_cli_keeps_monkeypatch_seams() -> None:
    from vibecheck import cli

    assert callable(cli._is_inside)
    assert callable(cli._is_interactive_tty)
    assert callable(cli._exit_code_for)
    assert callable(cli.run_scan)
    assert len(Path("src/vibecheck/cli.py").read_text(encoding="utf-8").splitlines()) < 200
