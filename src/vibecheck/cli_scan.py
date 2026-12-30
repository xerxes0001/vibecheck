"""Scan command implementation."""

from __future__ import annotations

import json
from pathlib import Path

import click

from vibecheck.cli_support import (
    _FAIL_ON_CHOICES,
    _build_config,
    _cli_boundary,
    _existing_path,
    _fail,
    _finalize_html_outputs,
    _render_summary,
    _usage,
    _validate_outputs,
    _write_atomic,
)
from vibecheck.config import ScanOverrides, VibeCheckConfig
from vibecheck.models import model_to_dict


@click.command()
@click.argument("path", type=_existing_path())
@click.option("--offline", is_flag=True, default=False, help="Make no outbound network requests.")
@click.option(
    "--fail-on",
    "fail_on",
    type=click.Choice(_FAIL_ON_CHOICES),
    default=None,
    help="Exit 1 when a finding meets this severity threshold.",
)
@click.option("--json", "json_path", default=None, help='Write scan JSON; "-" is stdout.')
@click.option("--sarif", "sarif_path", default=None, help='Write SARIF 2.1.0; "-" is stdout.')
@click.option(
    "--prompt-bundle",
    "prompt_bundle",
    is_flag=False,
    flag_value="vibecheck-prompt.md",
    default=None,
    help="Write a prompt bundle; without PATH uses ./vibecheck-prompt.md.",
)
@click.option("--out", "out_path", default=None, help="Write the interactive HTML report.")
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
    help="Explicit TOML configuration file.",
)
@click.option("--include", "include", multiple=True, help="Include pattern (repeatable).")
@click.option("--exclude", "exclude", multiple=True, help="Exclude pattern (repeatable).")
@click.option(
    "--lens",
    "lens",
    multiple=True,
    help="Run production lens(es); repeatable or comma-separated (default: none).",
)
@click.option("--no-cache", is_flag=True, default=False, help="Disable the content-hash cache.")
@click.option("--workers", type=int, default=0, help="Worker count; 0 uses the configured value.")
@click.option(
    "--runner-timeout",
    "runner_timeout",
    type=float,
    default=0.0,
    help="Per-runner timeout in seconds; 0 uses the configured value.",
)
@click.option("--ai", is_flag=True, default=False, help="Enable the optional AI review layer.")
@click.option(
    "--ai-dry-run",
    "ai_dry_run",
    is_flag=True,
    default=False,
    help="Show what AI review would send, without a network call.",
)
@click.option(
    "--ai-max-files",
    "ai_max_files",
    type=int,
    default=0,
    help="Maximum files considered by AI review; 0 uses the configured value.",
)
def scan(
    path: Path,
    offline: bool,
    fail_on: str | None,
    json_path: str | None,
    sarif_path: str | None,
    prompt_bundle: str | None,
    out_path: str | None,
    html_output: bool,
    open_report: bool,
    config_path: Path | None,
    include: tuple[str, ...],
    exclude: tuple[str, ...],
    lens: tuple[str, ...],
    no_cache: bool,
    workers: int,
    runner_timeout: float,
    ai: bool,
    ai_dry_run: bool,
    ai_max_files: int,
) -> None:
    """Scan PATH for security and code-quality issues."""
    from vibecheck import cli as cli_module
    selected_lenses = _parse_lens_arguments(lens)
    if html_output and out_path is not None:
        _usage("use either --out or --html, not both")
    generated_html: Path | None = None
    if html_output or (open_report and out_path is None):
        generated_html = cli_module._temp_html_path(path)
    outputs = {
        "json": json_path,
        "sarif": sarif_path,
        "prompt": prompt_bundle,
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
        ai_requested=bool(ai or ai_dry_run),
        ai_dry_run=ai_dry_run,
        ai_max_files=ai_max_files,
    )
    ai_requested = bool(ai or ai_dry_run)
    ai_overrides = ScanOverrides(
        ai_requested=ai_requested,
        ai_dry_run=ai_dry_run,
    )
    reviewer = _load_ai_reviewer(config) if ai_requested else None
    scan_kwargs: dict[str, object] = {}
    if selected_lenses:
        scan_kwargs["lenses"] = selected_lenses
    report = _cli_boundary(
        lambda: cli_module.run_scan(
            path,
            config=config,
            overrides=ai_overrides if ai_requested else None,
            ai_reviewer=reviewer,  # type: ignore[arg-type]
            **scan_kwargs,
        ),
        failure="scan failed",
    )

    machine_stdout = any(value == "-" for value in validated.values())
    _render_summary(report, to_stderr=machine_stdout)
    _emit_outputs(report, validated)
    _finalize_html_outputs(
        validated=validated,
        generated_html=generated_html,
        open_report=open_report,
        out_path=out_path,
        machine_stdout=machine_stdout,
    )
    if cli_module._is_interactive_tty() and all(value is None for value in outputs.values()):
        click.echo(
            "Tip: add --html --open for an interactive report, or "
            "--prompt-bundle - for a paste-ready AI fix prompt."
        )
    exit_code = cli_module._exit_code_for(report, config.fail_on)
    if exit_code:
        raise click.exceptions.Exit(exit_code)


def _report_json(report: object) -> str:
    try:
        from vibecheck.report.json import report_to_json  # type: ignore[import-not-found]
    except ImportError:
        return json.dumps(model_to_dict(report), indent=2) + "\n"
    text = report_to_json(report)
    return text if text.endswith("\n") else text + "\n"


def _report_sarif(report: object) -> str:
    try:
        from vibecheck.export.sarif import to_sarif  # type: ignore[import-not-found]
    except ImportError:
        _fail("SARIF export is not available in this build")
    return json.dumps(to_sarif(report), indent=2) + "\n"


def _report_html(report: object) -> str:
    try:
        from vibecheck.report.html import render_html
    except ImportError:
        _fail("HTML report is not available in this build")
    return _cli_boundary(
        lambda: render_html(report),  # type: ignore[arg-type]
        failure="could not render HTML report",
    )


def _report_prompt_bundle(report: object) -> str:
    try:
        from vibecheck.export.prompt_bundle import render_prompt_bundle  # type: ignore[import-not-found]
    except ImportError:
        _fail("prompt bundle export is not available in this build")
    text = render_prompt_bundle(report)
    return text if text.endswith("\n") else text + "\n"


def _emit_stdout(text: str) -> None:
    if text.endswith("\n"):
        click.echo(text, nl=False)
    else:
        click.echo(text)


def _emit_outputs(report: object, outputs: dict[str, str | Path]) -> None:
    renderers = {
        "json": _report_json,
        "sarif": _report_sarif,
        "prompt": _report_prompt_bundle,
        "out": _report_html,
        "html": _report_html,
    }
    for key, destination in outputs.items():
        text = renderers[key](report)
        if destination == "-":
            _emit_stdout(text)
        else:
            _write_atomic(Path(destination), text)


def _parse_lens_arguments(
    values: tuple[str, ...], *, default: tuple[str, ...] = ()
) -> tuple[str, ...]:
    raw = tuple(values) if values else tuple(default)
    if not raw:
        return ()
    try:
        from vibecheck.lenses import parse_lens_selection
    except ImportError:
        _fail("lens support is not available in this build")
    try:
        return tuple(parse_lens_selection(raw))
    except ValueError as error:
        _usage(f"invalid lens selection: {error}")


def _load_ai_reviewer(config: VibeCheckConfig) -> object | None:
    """Lazily load the optional Wave 2 AI reviewer when it is installed."""
    try:
        from vibecheck.ai.reviewer import create_reviewer  # type: ignore[import-not-found]
    except ImportError:
        return None
    try:
        return create_reviewer(config)
    except TypeError:
        try:
            return create_reviewer()
        except Exception:  # noqa: BLE001 - optional service
            return None
    except Exception:  # noqa: BLE001 - optional service
        return None
