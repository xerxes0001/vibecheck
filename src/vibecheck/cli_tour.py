"""A short, offline reading guide built from the architecture graph."""

from __future__ import annotations

import json
from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath

import click
from rich.console import Console
from rich.text import Text

from vibecheck.cli_support import _cli_boundary, _existing_path, _usage
from vibecheck.config import ConfigError, ScanOverrides, load_config
from vibecheck.graph import (
    READING_ORDER_LIMIT,
    EdgeKind,
    GraphEdge,
    GraphNode,
    NodeKind,
    RepoGraph,
    build_graph,
    select_reading_order,
)


@dataclass(frozen=True)
class TourStop:
    file: str
    symbol: str
    reasons: tuple[str, ...]
    imported_by: str | None = None
    import_line: int | None = None
    imports: str | None = None

    def to_dict(self, *, reverse: bool) -> dict[str, object]:
        data = asdict(self)
        if not reverse:
            del data["imports"]
        return data


def _resolve_file(nodes: dict[str, GraphNode], value: str, option: str) -> str:
    """Resolve indexed names only, preferring an exact project-relative path."""
    raw = value.replace("\\", "/")
    path = PurePosixPath(raw)
    error = f"{option} must match one indexed source file relative to PATH"
    if not path.parts or path.is_absolute() or PureWindowsPath(raw).drive or ".." in path.parts:
        _usage(error)
    name = path.as_posix()
    matches = [node for node in nodes.values() if node.file == name]
    if not matches and not raw.startswith("./"):
        # Match complete path components, never e.g. `app.py` against `myapp.py`.
        matches = [node for node in nodes.values() if node.file.endswith("/" + name)]
    if not matches:
        _usage(error)
    if len(matches) != 1:
        paths = sorted(node.file for node in matches)
        examples = "\n".join(f"  {item!r}" for item in paths[:5])
        more = f"\n  … and {len(paths) - 5} more" if len(paths) > 5 else ""
        _usage(f"{option} matches {len(paths)} files. Use a longer path:\n{examples}{more}")
    return matches[0].id


def _import_path(
    graph: RepoGraph,
    nodes: dict[str, GraphNode],
    root: str | None,
    target: str | None,
    limit: int,
    *,
    reverse: bool,
) -> list[tuple[str, GraphEdge | None]]:
    """Walk once from the chosen file, or from all entry points at distance zero."""
    if root is None:
        # Seed one queue in path order so equal-length routes have a stable winner.
        roots = sorted(
            (node.id for node in nodes.values() if node.kind is NodeKind.ENTRYPOINT),
            key=lambda key: (nodes[key].file, key),
        )
        if not roots:
            _usage("No entry points detected; --to requires --start FILE in this project.")
    else:
        roots = [root]

    adjacent: dict[str, list[tuple[str, GraphEdge]]] = defaultdict(list)
    for edge in graph.edges:
        if edge.kind is not EdgeKind.IMPORTS or edge.source not in nodes or edge.target not in nodes:
            continue
        # Reverse only the walk: the line always belongs to the original importer.
        if reverse:
            adjacent[edge.target].append((edge.source, edge))
        else:
            adjacent[edge.source].append((edge.target, edge))
    parents: dict[str, GraphEdge | None] = dict.fromkeys(roots)
    queue = deque(roots)
    while queue:
        current = queue.popleft()
        if target is None and len(parents) >= limit:
            break
        if current == target:
            path = []
            while True:
                parent = parents[current]
                path.append((current, parent))
                if parent is None:
                    return path[::-1]
                current = parent.target if reverse else parent.source
        neighbors = sorted(adjacent[current], key=lambda item: (nodes[item[0]].file, item[0]))
        for neighbor, edge in neighbors:
            if neighbor not in parents:
                parents[neighbor] = edge
                queue.append(neighbor)
                if target is None and len(parents) >= limit:
                    break
    if target is not None:
        if root is None:
            _usage(
                "No indexed import path from any detected entry point to --to. "
                "Choose a starting file with --start FILE."
            )
        _usage("no directed import path found in the index; try swapping --start and --to")
    return list(parents.items())


def _stops(
    graph: RepoGraph, start: str | None, limit: int, destination: str | None, *, reverse: bool,
) -> list[TourStop]:
    if start is None and destination is None:
        ranked = graph.reading_order
        if limit > READING_ORDER_LIMIT:
            ranked = select_reading_order(graph, limit=limit)
        return [TourStop(s.file, s.symbol, s.reasons) for s in ranked[:limit]]

    # Resolve only indexed files. Do not open a second path supplied by the caller.
    nodes = {node.id: node for node in graph.nodes if node.id.startswith(("entry:", "file:"))}
    root = _resolve_file(nodes, start, "--start") if start is not None else None
    target = _resolve_file(nodes, destination, "--to") if destination is not None else None
    route = _import_path(graph, nodes, root, target, limit, reverse=reverse)
    if len(route) > limit:
        _usage(f"the shortest import path needs {len(route)} stops; omit --limit for the full path")
    steps = {s.node_id: s for s in select_reading_order(graph, limit=len(nodes))}
    stops: list[TourStop] = []
    for node_id, parent in route:
        node = nodes[node_id]
        step = steps.get(node_id)
        reasons = step.reasons if step and step.reasons else (node.role_summary,)
        stops.append(TourStop(
            node.file, step.symbol if step else "", reasons,
            imported_by=nodes[parent.source].file if parent and not reverse else None,
            import_line=parent.line if parent else None,
            imports=nodes[parent.target].file if parent and reverse else None,
        ))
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
@click.option("--start", metavar="FILE", help="Start from a relative path or unique filename.")
@click.option("--reverse", is_flag=True, help="Follow files that import --start, then their importers.")
@click.option(
    "--to", "destination", metavar="FILE",
    help="Trace the shortest import path from --start or the nearest detected entry point.",
)
@click.option("--limit", type=click.IntRange(1, 50), help="Maximum stops (default: 5, unlimited with --to).")
@click.option("--json", "json_output", is_flag=True, help="Write the reading guide as JSON to stdout.")
@click.option("--config", "config_path", type=_existing_path(), help="Explicit TOML configuration.")
def tour(
    path: Path, start: str | None, reverse: bool, destination: str | None, limit: int | None,
    json_output: bool, config_path: Path | None,
) -> None:
    """Get an offline reading guide to PATH, starting in the current folder by default."""
    if reverse and start is None:
        _usage("--reverse requires --start FILE")
    try:
        config = load_config(
            path if path.is_dir() else path.parent,
            overrides=ScanOverrides(offline=True, no_cache=True, config_path=config_path),
        )
    except ConfigError as error:
        _usage(f"invalid configuration: {error}")
    graph = _cli_boundary(lambda: build_graph(path, config=config), failure="tour failed")
    default_limit = max(1, len(graph.nodes)) if destination is not None else 5
    stops = _stops(graph, start, limit or default_limit, destination, reverse=reverse)
    if json_output:
        click.echo(json.dumps({
            "incomplete": graph.incomplete,
            "warnings": graph.metrics.warnings,
            "steps": [stop.to_dict(reverse=reverse) for stop in stops],
        }, indent=2))
        return

    console = Console(highlight=False, markup=False)
    heading = "Import tour" if start else "Reading tour"
    if reverse:
        heading = "Reverse import tour"
    if destination is not None:
        hops = len(stops) - 1
        direction = "reverse " if reverse else ""
        heading = f"Shortest {direction}import path · {hops} hop{'s' if hops != 1 else ''}"
        if start is None:
            heading += " from nearest entry point"
    console.print(heading, style="bold cyan")
    if graph.incomplete:
        console.print("Partial index. Some files may be missing.", style="yellow")
        for warning in graph.metrics.warnings[:3]:
            console.print(Text(warning))
    if not stops:
        console.print("No source files to recommend. Check the folder and ignore settings.")
    for number, stop in enumerate(stops, 1):
        console.print(Text(f"{number}. {stop.file}", style="bold"))
        location = f":{stop.import_line}" if stop.import_line else ""
        if stop.imported_by:
            console.print(Text(f"   Imported by {stop.imported_by}{location}"))
        elif stop.imports:
            console.print(Text(f"   {stop.file}{location} imports {stop.imports}"))
        if stop.symbol:
            label = "Start at" if "entrypoint" in stop.reasons else "Symbol:"
            console.print(Text(f"   {label} {stop.symbol}", style="cyan"))
        if stop.reasons:
            console.print(Text("   " + " · ".join(_describe(reason) for reason in stop.reasons)))
