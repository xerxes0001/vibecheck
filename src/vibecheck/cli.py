"""Command-line interface for VibeCheck."""

from __future__ import annotations

import shutil

import click
from rich.console import Console

from vibecheck import __version__

SCANNERS = ("ruff", "bandit", "pip-audit", "semgrep", "gitleaks", "eslint", "npm")

console = Console()


@click.group()
@click.version_option(__version__, prog_name="vibecheck")
def main() -> None:
    """VibeCheck: friendly security and code-quality checks for vibe-coded projects."""


@main.command()
def doctor() -> None:
    """Show which external scanners are available on PATH."""
    console.print(f"[bold]VibeCheck {__version__} doctor[/bold]")
    for scanner in SCANNERS:
        location = shutil.which(scanner)
        if location:
            console.print(f"  {scanner}: [green]installed[/green] ({location})")
        else:
            console.print(f"  {scanner}: [yellow]missing[/yellow]")


if __name__ == "__main__":
    main()
