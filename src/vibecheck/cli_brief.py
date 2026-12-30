"""Implementation of ``vibecheck brief``."""

from __future__ import annotations

from pathlib import Path

import click

from vibecheck._cli_brief_support import (
    _brief_temp_html_path,
    _build_report,
    _collect_inputs,
    _enrich_report,
    _redacted_path,
    _render_ai_dry_run,
    _render_brief_summary,
    _render_html,
    _render_markdown,
    _run_interactive,
    _serialize_report,
    _validate_flag_combinations,
    _write_payload,
)
from vibecheck.cli_scan import _parse_lens_arguments
from vibecheck.cli_support import (
    _build_config,
    _existing_path,
    _open_report,
    _validate_outputs,
    _write_atomic,
)


@click.command("brief")
@click.argument("path", type=_existing_path())
@click.option(
    "--mode",
    type=click.Choice(["overview", "interview", "review"]),
    default="overview",
    show_default=True,
    help="Brief focus: overview, interview, or review.",
)
@click.option("--out", "out_path", default=None, help="Write the HTML study deck to PATH (not '-').")
@click.option(
    "--html",
    "html_output",
    is_flag=True,
    default=False,
    help="Write the HTML study deck to a temporary path and print it.",
)
@click.option(
    "--open",
    "open_report",
    is_flag=True,
    default=False,
    help="Open the HTML study deck in a browser (TTY only; implies --html).",
)
@click.option("--markdown", "markdown_path", default=None, help='Write the Markdown guide; "-" is stdout.')
@click.option("--json", "json_path", default=None, help='Write the BriefReport JSON; "-" is stdout.')
@click.option(
    "--lens",
    "lens",
    multiple=True,
    help="Production lens(es); repeatable or comma-separated (default: all).",
)
@click.option(
    "--max-questions",
    "max_questions",
    type=int,
    default=12,
    show_default=True,
    help="Maximum questions in the brief (1-30).",
)
@click.option("--ai", is_flag=True, default=False, help="Enable the optional AI interview coach.")
@click.option(
    "--ai-dry-run",
    "ai_dry_run",
    is_flag=True,
    default=False,
    help="Build the AI packet without making any network call.",
)
@click.option(
    "--ai-max-files",
    "ai_max_files",
    type=int,
    default=8,
    show_default=True,
    help="Maximum files considered by the AI coach (1-30).",
)
@click.option(
    "--interactive",
    "interactive",
    is_flag=True,
    default=False,
    help="Run the TTY-only interview drill after building the brief.",
)
@click.option("--offline", is_flag=True, default=False, help="Make no outbound network requests.")
@click.option(
    "--config",
    "config_path",
    type=_existing_path(),
    default=None,
    help="Explicit TOML configuration file.",
)
@click.option("--no-cache", is_flag=True, default=False, help="Disable the content-hash cache.")
def brief_command(
    path: Path,
    mode: str,
    out_path: str | None,
    html_output: bool,
    open_report: bool,
    markdown_path: str | None,
    json_path: str | None,
    lens: tuple[str, ...],
    max_questions: int,
    ai: bool,
    ai_dry_run: bool,
    ai_max_files: int,
    interactive: bool,
    offline: bool,
    config_path: Path | None,
    no_cache: bool,
) -> None:
    """Build an offline study brief with a guided tour and interview questions."""
    from vibecheck import cli as cli_module

    _validate_flag_combinations(
        out_path=out_path,
        html_output=html_output,
        markdown_path=markdown_path,
        json_path=json_path,
        ai=ai,
        ai_dry_run=ai_dry_run,
        offline=offline,
        interactive=interactive,
        max_questions=max_questions,
        ai_max_files=ai_max_files,
        is_tty=cli_module._is_interactive_tty(),
    )
    generated_html: Path | None = None
    if html_output or (open_report and out_path is None):
        generated_html = _brief_temp_html_path(path)
    outputs = {
        "json": json_path,
        "markdown": markdown_path,
        "out": out_path,
        "html": str(generated_html) if generated_html is not None else None,
    }
    validated = _validate_outputs(outputs, path)
    selected_lenses = _parse_lens_arguments(lens, default=("all",))
    config = _build_config(
        path,
        config_path=config_path,
        offline=offline,
        fail_on=None,
        include=(),
        exclude=(),
        no_cache=no_cache,
        workers=0,
        runner_timeout=0.0,
        ai_requested=bool(ai or ai_dry_run),
        ai_dry_run=ai_dry_run,
        ai_max_files=ai_max_files,
    )
    inputs = _collect_inputs(path, config=config, lens_selection=selected_lenses)
    report = _build_report(inputs, mode=mode, max_questions=max_questions)
    if ai or ai_dry_run:
        report = _enrich_report(
            report,
            inputs=inputs,
            config=config,
            mode=mode,
            max_questions=max_questions,
            max_files=ai_max_files,
            dry_run=ai_dry_run,
        )

    machine_stdout = any(value == "-" for value in validated.values())
    to_stderr = machine_stdout or interactive
    _render_brief_summary(report, to_stderr=to_stderr)
    if ai_dry_run and not machine_stdout:
        click.echo(
            _render_ai_dry_run(
                report,
                inputs=inputs,
                mode=mode,
                max_files=ai_max_files,
            ),
            err=to_stderr,
        )
    if "json" in validated:
        _write_payload(validated["json"], _serialize_report(report))
    if "markdown" in validated:
        _write_payload(validated["markdown"], _render_markdown(report))
    if "out" in validated or "html" in validated:
        destination = validated.get("out") or validated.get("html")
        _write_atomic(Path(destination), _render_html(report))
    if generated_html is not None:
        click.echo(
            f"HTML brief: {_redacted_path(validated['html'])}",
            err=to_stderr,
        )
    if open_report:
        opened = validated.get("out") if out_path is not None else validated.get("html")
        if isinstance(opened, Path):
            _open_report(opened)
    if interactive:
        _run_interactive(
            report,
            inputs=inputs,
            config=config,
            ai=bool(ai),
            mode=mode,
        )
    elif cli_module._is_interactive_tty() and all(value is None for value in outputs.values()):
        click.echo("Tip: add --html --open for the study deck, or --interactive to drill.")


def register(group: click.Group) -> None:
    """Register the brief command on a Click group."""
    group.add_command(brief_command)


__all__ = [
    "_build_report",
    "_collect_inputs",
    "_enrich_report",
    "_render_html",
    "_render_markdown",
    "_serialize_report",
    "_validate_flag_combinations",
    "brief_command",
    "register",
]
