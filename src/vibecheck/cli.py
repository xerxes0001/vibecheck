"""Command-line interface for VibeCheck."""

from __future__ import annotations

import shutil
from pathlib import Path

import click
from rich.console import Console

from vibecheck import __version__
from vibecheck.checks import run_checks
from vibecheck.detect import detect
from vibecheck.explain import DEFAULT_MODEL, DEFAULT_URL, explain_findings
from vibecheck.merge import dedupe_secrets
from vibecheck.report import findings_as_json, render_html, render_report
from vibecheck.runners import (
    bandit_runner,
    eslint_runner,
    gitleaks_runner,
    npm_audit_runner,
    pip_audit_runner,
    ruff_runner,
    semgrep_runner,
)

SCANNERS = ("ruff", "bandit", "pip-audit", "semgrep", "gitleaks", "eslint", "npm")

console = Console()


def _first_useful_line(stderr: str | None) -> str:
    """Pick the line of a tool's error output that actually says something."""
    lines = [line.strip() for line in (stderr or "").splitlines() if line.strip()]
    if not lines:
        return ""
    for line in lines:
        lowered = line.lower()
        if "error" in lowered or "cannot" in lowered or "not found" in lowered:
            return line[:160]
    return lines[-1][:160]


def _is_inside(candidate: Path, folder: Path) -> bool:
    """True when *candidate* sits inside *folder*."""
    try:
        candidate.relative_to(folder.resolve())
    except ValueError:
        return False
    return True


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
@click.option(
    "--no-ai",
    is_flag=True,
    help="Keep the built-in explanations and do not ask a local model to rewrite them.",
)
@click.option(
    "--ai-model",
    default=DEFAULT_MODEL,
    show_default=True,
    help="Ollama model used to rewrite explanations in simpler words.",
)
@click.option(
    "--ollama-url",
    default=DEFAULT_URL,
    show_default=True,
    help="Where the local Ollama server is listening.",
)
@click.option(
    "--json",
    "json_output",
    is_flag=True,
    help="Also write findings.json next to the report.",
)
@click.option(
    "--offline",
    is_flag=True,
    help="Skip the checks that need the network (package existence).",
)
@click.option(
    "--out",
    "out_path",
    type=click.Path(path_type=Path),
    default=None,
    help="Where to write the HTML report. Defaults to vibecheck-report.html "
    "in the current folder.",
)
def scan(
    path: Path,
    no_ai: bool,
    ai_model: str,
    ollama_url: str,
    json_output: bool,
    offline: bool,
    out_path: Path | None,
) -> None:
    """Scan PATH for security and code-quality issues."""
    detected = detect(path)
    findings = []
    checks: list[tuple[str, str, str]] = []
    runners = (
        ruff_runner,
        bandit_runner,
        pip_audit_runner,
        gitleaks_runner,
        semgrep_runner,
        eslint_runner,
        npm_audit_runner,
    )
    for runner in runners:
        result = runner.run_with_status(path)
        reason = ""
        if result.status != "ran":
            reason = _first_useful_line(result.stderr)
        checks.append((runner.name, result.status, reason))
        findings.extend(result.findings)
    check_findings, check_statuses = run_checks(path, offline=offline)
    findings.extend(check_findings)
    checks.extend(check_statuses)

    findings = dedupe_secrets(findings)

    explained = explain_findings(
        findings,
        enabled=not no_ai,
        model=ai_model,
        url=ollama_url,
    )
    findings = explained.findings
    checks.append(("ai-explanations", explained.status, explained.reason))

    render_report(
        findings,
        console=console,
        root=path,
        detected=detected,
        checks=checks,
    )

    report_path = (out_path or Path.cwd() / "vibecheck-report.html").resolve()
    if _is_inside(report_path, path):
        # The scanned folder is never written to.
        raise click.ClickException(
            f"refusing to write the report inside the scanned folder: {report_path}"
        )

    report_path.write_text(
        render_html(findings, root=path, detected=detected, checks=checks),
        encoding="utf-8",
    )
    console.print(f"[green]Report written to[/green] {report_path}")

    if json_output:
        json_path = report_path.with_name("findings.json")
        if _is_inside(json_path, path):
            raise click.ClickException(
                f"refusing to write findings.json inside the scanned folder: {json_path}"
            )
        json_path.write_text(findings_as_json(findings), encoding="utf-8")
        console.print(f"[green]Findings written to[/green] {json_path}")


if __name__ == "__main__":
    main()
