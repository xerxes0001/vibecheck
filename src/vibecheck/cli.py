"""Command-line interface for VibeCheck."""

from __future__ import annotations

import tempfile

import click

from vibecheck import __version__
from vibecheck.cli_admin import doctor, mcp, rules
from vibecheck.cli_map import map_command
from vibecheck.cli_scan import scan
from vibecheck.cli_support import (
    _exit_code_for,
    _is_inside,
    _is_interactive_tty,
    _temp_html_path,
)
from vibecheck.cli_tour import tour
from vibecheck.cli_verify import verify
from vibecheck.engine import run_scan


@click.group()
@click.version_option(__version__, prog_name="vibecheck")
def main() -> None:
    """VibeCheck: friendly security and code-quality checks for vibe-coded projects."""


main.add_command(scan)
main.add_command(map_command)
main.add_command(tour)
main.add_command(verify)
main.add_command(doctor)
main.add_command(rules)
main.add_command(mcp)

try:
    from vibecheck.cli_brief import register as _register_brief
except ImportError:
    _register_brief = None
if _register_brief is not None:
    _register_brief(main)


__all__ = [
    "_exit_code_for",
    "_is_inside",
    "_is_interactive_tty",
    "_temp_html_path",
    "main",
    "run_scan",
    "tempfile",
]
