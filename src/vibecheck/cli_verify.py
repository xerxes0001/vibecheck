"""Verify command implementation."""

from __future__ import annotations

from pathlib import Path

import click
from rich.console import Console

from vibecheck.cli_scan import _emit_outputs
from vibecheck.cli_support import (
    _FAIL_ON_CHOICES,
    _build_config,
    _cli_boundary,
    _existing_path,
    _fail,
    _finalize_html_outputs,
    _usage,
    _validate_outputs,
)


@click.command()
@click.argument("path", type=_existing_path())
@click.option("--against", type=_existing_path(), default=None)
@click.option("--git-base", "git_base", default=None)
@click.option("--offline", is_flag=True, default=False)
@click.option(
    "--fail-on",
    "fail_on",
    type=click.Choice(_FAIL_ON_CHOICES),
    default=None,
)
@click.option("--json", "json_path", default=None)
@click.option("--out", "out_path", default=None)
@click.option(
    "--html",
    "html_output",
    is_flag=True,
    default=False,
    help="Write the interactive HTML report to a temporary path and print it.",
)
@click.option(
    "--open",
    "open_report",
    is_flag=True,
    default=False,
    help="Open the HTML report in a browser (implies --html when --out is absent).",
)
@click.option(
    "--config",
    "config_path",
    type=_existing_path(),
    default=None,
)
@click.option("--include", "include", multiple=True)
@click.option("--exclude", "exclude", multiple=True)
@click.option("--no-cache", is_flag=True, default=False)
@click.option("--workers", type=int, default=0)
@click.option("--runner-timeout", "runner_timeout", type=float, default=0.0)
def verify(
    path: Path,
    against: Path | None,
    git_base: str | None,
    offline: bool,
    fail_on: str | None,
    json_path: str | None,
    out_path: str | None,
    html_output: bool,
    open_report: bool,
    config_path: Path | None,
    include: tuple[str, ...],
    exclude: tuple[str, ...],
    no_cache: bool,
    workers: int,
    runner_timeout: float,
) -> None:
    """Verify that previous findings were fixed and not hidden."""
    from vibecheck import cli as cli_module
    if (against is None) == (git_base is None):
        raise click.UsageError("exactly one of --against or --git-base is required")
    if html_output and out_path is not None:
        _usage("use either --out or --html, not both")
    generated_html: Path | None = None
    if html_output or (open_report and out_path is None):
        generated_html = cli_module._temp_html_path(path)
    outputs = {
        "json": json_path,
        "out": out_path,
        "html": str(generated_html) if generated_html is not None else None,
    }
    validated = _validate_outputs(outputs, path)
    config = _build_config(
        path,
        config_path=config_path,
        offline=offline,
        fail_on=fail_on,
        include=include,
        exclude=exclude,
        no_cache=no_cache,
        workers=workers,
        runner_timeout=runner_timeout,
        ai_requested=False,
        ai_dry_run=False,
        ai_max_files=0,
    )
    try:
        from vibecheck.verify import run_verify_command  # type: ignore[import-not-found]
    except ImportError:
        _fail("verify is not available in this build")
    report = _cli_boundary(
        lambda: run_verify_command(
            path,
            against=against,
            git_base=git_base,
            config=config,
        ),
        failure="verify failed",
    )

    machine_stdout = any(value == "-" for value in validated.values())
    summary = report.summary
    console = Console(stderr=machine_stdout, highlight=False)
    console.print(
        f"{summary.fixed} fixed, {summary.still_open} still open, "
        f"{summary.new} new, {summary.cheated} cheated"
    )
    _emit_outputs(report, validated)
    _finalize_html_outputs(
        validated=validated,
        generated_html=generated_html,
        open_report=open_report,
        out_path=out_path,
        machine_stdout=machine_stdout,
    )
    exit_code = cli_module._exit_code_for(report, config.fail_on)
    if getattr(report, "scorecard", None) and report.scorecard.triggered:
        exit_code = 1
    if exit_code:
        raise click.exceptions.Exit(exit_code)
