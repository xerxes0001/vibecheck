"""Architecture map command implementation."""

from __future__ import annotations

from pathlib import Path

import click
from rich.console import Console

from vibecheck.cli_scan import _emit_stdout, _parse_lens_arguments
from vibecheck.cli_support import (
    _build_config,
    _cli_boundary,
    _existing_path,
    _fail,
    _open_report,
    _usage,
    _validate_outputs,
    _write_atomic,
)
from vibecheck.config import VibeCheckConfig
from vibecheck.graph import repo_graph_to_json
from vibecheck.redaction import redact_text


@click.command("map")
@click.argument("path", type=_existing_path())
@click.option(
    "--out",
    "out_path",
    default=None,
    help="Write the interactive HTML architecture map to PATH.",
)
@click.option(
    "--html",
    "html_output",
    is_flag=True,
    default=False,
    help="Write the interactive HTML map to a temporary path and print it.",
)
@click.option(
    "--open",
    "open_report",
    is_flag=True,
    default=False,
    help="Open the HTML map in a browser (implies --html when --out is absent).",
)
@click.option(
    "--json",
    "json_path",
    default=None,
    help='Write the RepoGraph JSON; "-" is stdout.',
)
@click.option(
    "--mermaid",
    "mermaid_path",
    default=None,
    help='Write a Mermaid flowchart; "-" is stdout.',
)
@click.option(
    "--mermaid-max-nodes",
    "mermaid_max_nodes",
    type=int,
    default=None,
    help="Show up to N individual Mermaid nodes, overriding --detail and the line budget.",
)
@click.option(
    "--detail",
    type=click.Choice(["auto", "clustered", "full"]),
    default="auto",
    show_default=True,
    help="Node detail level for HTML and Mermaid maps.",
)
@click.option(
    "--lens",
    "lens",
    multiple=True,
    help="Production lens(es); repeatable or comma-separated (default: all).",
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
def map_command(
    path: Path,
    out_path: str | None,
    html_output: bool,
    open_report: bool,
    json_path: str | None,
    mermaid_path: str | None,
    mermaid_max_nodes: int | None,
    detail: str,
    lens: tuple[str, ...],
    offline: bool,
    config_path: Path | None,
    no_cache: bool,
) -> None:
    """Render an architecture map of PATH as JSON, Mermaid, or interactive HTML."""
    from vibecheck import cli as cli_module
    if html_output and out_path is not None:
        _usage("use either --out or --html, not both")
    if json_path == "-" and mermaid_path == "-":
        _usage("only one of --json or --mermaid may write to stdout")
    generated_html: Path | None = None
    if html_output or (open_report and out_path is None):
        generated_html = cli_module._temp_html_path(path)
    outputs = {
        "json": json_path,
        "mermaid": mermaid_path,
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
        ai_requested=False,
        ai_dry_run=False,
        ai_max_files=0,
    )
    bundle = _run_map_bundle(
        path,
        config=config,
        lens_selection=selected_lenses,
    )
    graph = getattr(bundle, "graph", None)
    if graph is None:
        _fail("map generation returned no graph")
    findings = tuple(getattr(bundle, "findings", ()) or ())
    machine_stdout = any(value == "-" for value in validated.values())
    _render_map_summary(bundle, to_stderr=machine_stdout)
    if "json" in validated:
        text = repo_graph_to_json(graph)
        _emit_map_payload(validated["json"], text)
    if "mermaid" in validated:
        text = _map_mermaid(graph, detail=detail, max_nodes=mermaid_max_nodes)
        _emit_map_payload(validated["mermaid"], text)
    if "out" in validated or "html" in validated:
        destination = validated.get("out") or validated.get("html")
        text = _map_html(
            graph,
            findings=findings,
            detail=detail,
            lens_selection=selected_lenses,
        )
        _write_atomic(Path(destination), text)
    _finalize_map_outputs(
        validated=validated,
        generated_html=generated_html,
        open_report=open_report,
        out_path=out_path,
        machine_stdout=machine_stdout,
    )
    if cli_module._is_interactive_tty() and all(value is None for value in outputs.values()):
        click.echo(
            "Tip: add --html --open for an interactive map, or "
            "--json - for the RepoGraph."
        )


def _run_map_bundle(
    path: Path,
    *,
    config: VibeCheckConfig,
    lens_selection: tuple[str, ...],
) -> object:
    try:
        from vibecheck.graph.service import build_map_bundle
    except ImportError:
        _fail("architecture map is not available in this build")
    return _cli_boundary(
        lambda: build_map_bundle(
            path,
            config=config,
            lens_selection=lens_selection,
        ),
        failure="map failed",
    )


def _map_mermaid(
    graph: object,
    *,
    detail: str = "auto",
    max_nodes: int | None = None,
) -> str:
    try:
        from vibecheck.export.mermaid import to_mermaid
    except ImportError:
        _fail("Mermaid export is not available in this build")
    return _cli_boundary(
        lambda: to_mermaid(graph, detail=detail, max_nodes=max_nodes),  # type: ignore[arg-type]
        failure="could not render Mermaid map",
    )


def _map_html(
    graph: object,
    *,
    findings: tuple[object, ...],
    detail: str,
    lens_selection: tuple[str, ...],
) -> str:
    try:
        from vibecheck.report.map_html import render_map_html
    except ImportError:
        _fail("HTML map rendering is not available in this build")
    return _cli_boundary(
        lambda: render_map_html(
            graph,  # type: ignore[arg-type]
            findings=findings,  # type: ignore[arg-type]
            detail=detail,
            lens_selection=lens_selection,
        ),
        failure="could not render HTML map",
    )


def _emit_map_payload(destination: str | Path, text: str) -> None:
    if destination == "-":
        _emit_stdout(text)
        return
    _write_atomic(Path(destination), text if text.endswith("\n") else text + "\n")


def _render_map_summary(bundle: object, *, to_stderr: bool) -> None:
    graph = getattr(bundle, "graph", None)
    if graph is None:
        return
    console = Console(stderr=to_stderr, highlight=False, markup=False)
    console.print(
        f"Architecture map: {len(graph.nodes)} node(s), "
        f"{len(graph.edges)} edge(s), {len(graph.flows)} flow(s)"
    )
    for card in getattr(graph, "lens_scorecards", ()) or ():
        status = getattr(card, "status", "")
        status = getattr(status, "value", status)
        console.print(
            f"{getattr(card, 'lens', 'lens')}: {status} "
            f"({getattr(card, 'score', 0)})"
        )
    if getattr(graph, "incomplete", False):
        console.print("The map is incomplete; see graph warnings.")


def _finalize_map_outputs(
    *,
    validated: dict[str, str | Path],
    generated_html: Path | None,
    open_report: bool,
    out_path: str | None,
    machine_stdout: bool,
) -> None:
    if generated_html is not None:
        click.echo(
            f"HTML map: {redact_text(str(validated['html']))}",
            err=machine_stdout,
        )
    if open_report:
        opened = (
            validated.get("out") if out_path is not None else validated.get("html")
        )
        if isinstance(opened, Path):
            _open_report(opened)
