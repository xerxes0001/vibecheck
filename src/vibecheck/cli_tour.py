"""A short, offline reading guide built from the architecture graph."""

from __future__ import annotations

import json
from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath

import click
from rich.console import Console
from rich.text import Text

from vibecheck.cli_support import _cli_boundary, _existing_path, _usage
from vibecheck.config import ConfigError, ScanOverrides, load_config
from vibecheck.graph import READING_ORDER_LIMIT, EdgeKind, RepoGraph, build_graph, select_reading_order


@dataclass(frozen=True)
class TourStop:
    file: str
    symbol: str
    reasons: tuple[str, ...]
    imported_by: str | None = None


def _stops(graph: RepoGraph, start: str | None, limit: int) -> list[TourStop]:
    if start is None:
        ranked = graph.reading_order
        if limit > READING_ORDER_LIMIT:
            ranked = select_reading_order(graph, limit=limit)
        return [TourStop(s.file, s.symbol, s.reasons) for s in ranked[:limit]]

    # Resolve only indexed files. Do not open a second path supplied by the caller.
    start = PurePosixPath(start.replace("\\", "/")).as_posix()
    nodes = {node.id: node for node in graph.nodes if node.id.startswith(("entry:", "file:"))}
    matches = [node.id for node in nodes.values() if node.file == start]
    if len(matches) != 1:
        _usage("--start must match one indexed source file relative to PATH")

    imports: dict[str, set[str]] = defaultdict(set)
    for edge in graph.edges:
        if edge.kind is EdgeKind.IMPORTS and edge.target in nodes:
            imports[edge.source].add(edge.target)
    steps = {s.node_id: s for s in select_reading_order(graph, limit=len(nodes))}
    queue = deque([(matches[0], None)])
    seen = set(matches)
    stops: list[TourStop] = []
    while queue and len(stops) < limit:
        node_id, parent = queue.popleft()
        node = nodes[node_id]
        step = steps.get(node_id)
        reasons = step.reasons if step and step.reasons else (node.role_summary,)
        stops.append(TourStop(node.file, step.symbol if step else "", reasons, parent))
        for child in sorted(imports[node_id] - seen, key=lambda key: (nodes[key].file, key)):
            seen.add(child)
            queue.append((child, node.file))
    return stops


def _describe(reason: str) -> str:
    for prefix, direction in (("fan-in ", "incoming"), ("fan-out ", "outgoing")):
        if reason.startswith(prefix):
            count = reason[len(prefix):]
            return f"{count} {direction} link{'s' if count != '1' else ''}"
    if reason == "reads 1 env variables":
        return "reads 1 environment variable"
    return reason.replace("entrypoint", "entry point")


@click.command()
@click.argument("path", type=_existing_path(), default=".")
@click.option("--start", metavar="FILE", help="Follow local imports from this project-relative file.")
@click.option("--limit", type=click.IntRange(1, 50), default=5, show_default=True, help="Maximum stops.")
@click.option("--json", "json_output", is_flag=True, help="Write the reading guide as JSON to stdout.")
@click.option("--config", "config_path", type=_existing_path(), help="Explicit TOML configuration.")
def tour(path: Path, start: str | None, limit: int, json_output: bool, config_path: Path | None) -> None:
    """Get an offline reading guide to PATH, starting in the current folder by default."""
    try:
        config = load_config(
            path if path.is_dir() else path.parent,
            overrides=ScanOverrides(offline=True, no_cache=True, config_path=config_path),
        )
    except ConfigError as error:
        _usage(f"invalid configuration: {error}")
    graph = _cli_boundary(lambda: build_graph(path, config=config), failure="tour failed")
    stops = _stops(graph, start, limit)
    if json_output:
        click.echo(json.dumps({
            "incomplete": graph.incomplete,
            "warnings": graph.metrics.warnings,
            "steps": [asdict(stop) for stop in stops],
        }, indent=2))
        return

    console = Console(highlight=False, markup=False)
    console.print("Import tour" if start else "Reading tour", style="bold cyan")
    if graph.incomplete:
        console.print("Partial index. Some files may be missing.", style="yellow")
        for warning in graph.metrics.warnings[:3]:
            console.print(Text(warning))
    if not stops:
        console.print("No source files to recommend. Check the folder and ignore settings.")
    for number, stop in enumerate(stops, 1):
        console.print(Text(f"{number}. {stop.file}", style="bold"))
        if stop.imported_by:
            console.print(Text(f"   Imported by {stop.imported_by}"))
        if stop.symbol:
            label = "Start at" if "entrypoint" in stop.reasons else "Symbol:"
            console.print(Text(f"   {label} {stop.symbol}", style="cyan"))
        if stop.reasons:
            console.print(Text("   " + " · ".join(_describe(reason) for reason in stop.reasons)))
