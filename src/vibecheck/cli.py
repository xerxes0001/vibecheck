"""Command-line interface for VibeCheck."""

from __future__ import annotations

import shutil
from pathlib import Path

import click
from rich.console import Console

from vibecheck import __version__
from vibecheck.detect import detect
from vibecheck.report import render_report
from vibecheck.runners import (
    bandit_runner,
    gitleaks_runner,
    pip_audit_runner,
    ruff_runner,
    semgrep_runner,
)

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


@main.command()
@click.argument("path", type=click.Path(exists=True, path_type=Path))
@click.option("--no-ai", is_flag=True, help="Skip AI explanations (reserved for a future release).")
@click.option(
    "--json",
    "json_output",
    is_flag=True,
    help="Emit JSON output (reserved for a future release).",
)
def scan(path: Path, no_ai: bool, json_output: bool) -> None:
    """Scan PATH for security and code-quality issues."""
    # --no-ai and --json are accepted for forward compatibility but are no-ops
    # in this phase.
    _ = (no_ai, json_output)

    detected = detect(path)
    findings = []
    checks: list[tuple[str, str, str]] = []
    for runner in (ruff_runner, bandit_runner, pip_audit_runner, gitleaks_runner, semgrep_runner):
        result = runner.run_with_status(path)
        reason = ""
        if result.status != "ran":
            reason = (result.stderr or "").strip().splitlines()[0][:120] if result.stderr else ""
        checks.append((runner.name, result.status, reason))
        findings.extend(result.findings)
    render_report(
        findings,
        console=console,
        root=path,
        detected=detected,
        checks=checks,
    )


if __name__ == "__main__":
    main()
