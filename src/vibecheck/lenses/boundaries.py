"""Trust-boundary production lens: route auth, client data, and query limits."""

from __future__ import annotations

import re
from collections import defaultdict, deque

from vibecheck.filesystem import FileIndex, SourceFile
from vibecheck.graph.extractors.js_lexer import Token, iter_tokens
from vibecheck.graph.models import (
    EdgeKind,
    GraphNode,
    Layer,
    NodeKind,
    RepoGraph,
)
from vibecheck.lenses.registry import lens_finding
from vibecheck.models import Finding, normalize_relative_path

_RULE_CAP = 10
_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_METHOD = re.compile(r"\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b")
_DB_SDKS = frozenset(
    {
        "@supabase/supabase-js",
        "firebase",
        "pg",
        "mysql2",
        "mongoose",
        "prisma",
        "@prisma/client",
        "better-sqlite3",
    }
)
_SERVER_ENV_NAMES = frozenset(
    {
        "DATABASE_URL",
        "POSTGRES_URL",
        "MONGO_URL",
        "SUPABASE_SERVICE_ROLE_KEY",
    }
)
_IMPORT_CONTEXT = frozenset({"import", "from", "require"})
_ENV_CONTEXT = frozenset({"env", "environ", "environment", "getenv"})
_LIMIT_QUERY = re.compile(r"(?i)\bLIMIT\s+\d+|\.limit\s*\(")
_PARAM_SEGMENT = re.compile(r"/:[^/]+")


def _route_methods(
    route: GraphNode,
    handles_edges: dict[str, list[str]],
) -> set[str]:
    methods = set(_METHOD.findall(route.role_summary.upper()))
    for label in handles_edges.get(route.id, ()):
        methods.update(_METHOD.findall(label.upper()))
    return methods


def _inconsistent_auth_findings(graph: RepoGraph) -> list[Finding]:
    routes = [node for node in graph.nodes if node.kind is NodeKind.API_ROUTE]
    route_ids = {node.id for node in routes}
    guarded: set[str] = set()
    handles: dict[str, list[str]] = defaultdict(list)
    for edge in graph.edges:
        if edge.kind is EdgeKind.GUARDED_BY_AUTH:
            if edge.source in route_ids:
                guarded.add(edge.source)
            if edge.target in route_ids:
                guarded.add(edge.target)
        elif edge.kind is EdgeKind.HANDLES_ROUTE and edge.target in route_ids:
            handles[edge.target].append(edge.label)
    if not guarded:
        return []

    unsafe: list[Finding] = []
    for route in sorted(routes, key=lambda item: (item.file, item.line or 0, item.id)):
        if route.id in guarded:
            continue
        if not (_route_methods(route, handles) & _MUTATING_METHODS):
            continue
        unsafe.append(
            lens_finding(
                lens="boundaries",
                rule="inconsistent-route-auth",
                file=route.file or None,
                line=route.line,
                problem=(
                    "this mutating route is unguarded while another route "
                    "requires authentication."
                ),
            )
        )
    return unsafe[:_RULE_CAP]


def _has_import_context(tokens: list[Token], index: int) -> bool:
    for prior in reversed(tokens[max(0, index - 8) : index]):
        if prior.value == ";":
            return False
        if prior.kind == "identifier" and prior.value.lower() in _IMPORT_CONTEXT:
            return True
    return False


def _has_env_context(tokens: list[Token], index: int) -> bool:
    for prior in reversed(tokens[max(0, index - 6) : index]):
        if prior.value == ";":
            return False
        if prior.kind == "identifier" and prior.value.lower() in _ENV_CONTEXT:
            return True
    return False


def _source_db_line(source: SourceFile) -> tuple[int, str] | None:
    tokens = list(iter_tokens(source.text))
    for index, token in enumerate(tokens):
        lowered = token.value.lower()
        if token.kind == "string" and lowered in _DB_SDKS and _has_import_context(
            tokens, index
        ):
            return token.line, lowered
        if (
            token.kind == "identifier"
            and token.value in _SERVER_ENV_NAMES
        ):
            return token.line, token.value
        if (
            token.kind == "string"
            and token.value in _SERVER_ENV_NAMES
            and _has_env_context(tokens, index)
        ):
            return token.line, token.value
    return None


def _client_db_findings(
    graph: RepoGraph, files: FileIndex | None
) -> list[Finding]:
    client_by_id = {
        node.id: node for node in graph.nodes if node.layer is Layer.CLIENT
    }
    client_files = {
        node.file for node in client_by_id.values() if node.file
    }
    best: dict[str, tuple[int, str]] = {}
    for edge in graph.edges:
        if edge.kind is not EdgeKind.IMPORTS or edge.source not in client_by_id:
            continue
        specifier = edge.label.strip().strip("'\"")
        if specifier.lower() not in _DB_SDKS:
            continue
        file = edge.file or client_by_id[edge.source].file
        if not file:
            continue
        line = edge.line if edge.line is not None and edge.line >= 1 else 1
        current = best.get(file)
        if current is None or (line, specifier) < current:
            best[file] = (line, specifier)

    if files is not None:
        by_name = {source.relative: source for source in files.all_files}
        for file in sorted(client_files):
            normalized = normalize_relative_path(file)
            source = by_name.get(normalized or "")
            if source is None:
                continue
            matched = _source_db_line(source)
            if matched is None:
                continue
            line, symbol = matched
            current = best.get(file)
            if current is None or (line, symbol) < current:
                best[file] = (line, symbol)

    findings = [
        lens_finding(
            lens="boundaries",
            rule="client-direct-db-import",
            file=file,
            line=line,
            symbol=symbol,
            problem="browser code directly imports a database SDK or server-only database setting.",
        )
        for file, (line, symbol) in sorted(
            best.items(), key=lambda pair: (pair[0], pair[1][0])
        )
    ]
    return findings[:_RULE_CAP]


def _is_parameterized(path: str) -> bool:
    return "{" in path or bool(_PARAM_SEGMENT.search(path))


def _node_file(node: GraphNode) -> str:
    return normalize_relative_path(node.file) or ""


def _route_reachable_ids(graph: RepoGraph) -> set[str]:
    file_nodes: dict[str, list[str]] = defaultdict(list)
    for node in graph.nodes:
        if node.kind in {
            NodeKind.ENTRYPOINT,
            NodeKind.UI_PAGE,
            NodeKind.UI_COMPONENT,
            NodeKind.SERVICE_MODULE,
        }:
            file = _node_file(node)
            if file:
                file_nodes[file].append(node.id)

    starts: set[str] = set()
    for route in graph.nodes:
        if route.kind is not NodeKind.API_ROUTE:
            continue
        if _is_parameterized(route.label):
            continue
        starts.add(route.id)
        starts.update(file_nodes.get(_node_file(route), ()))
    if not starts:
        return set()

    outgoing: dict[str, list[str]] = defaultdict(list)
    for edge in graph.edges:
        if edge.kind is EdgeKind.IMPORTS:
            outgoing[edge.source].append(edge.target)
    reachable = set(starts)
    queue = deque(sorted(starts))
    while queue:
        current = queue.popleft()
        for target in sorted(outgoing.get(current, ())):
            if target in reachable:
                continue
            reachable.add(target)
            queue.append(target)
    return reachable


def _bounded_at_line(source: SourceFile, line: int) -> bool:
    lines = source.text.splitlines()
    start = max(0, line - 2)
    end = min(len(lines), line + 1)
    return any(_LIMIT_QUERY.search(text) for text in lines[start:end])


def _unbounded_query_findings(
    graph: RepoGraph, files: FileIndex | None
) -> list[Finding]:
    reachable = _route_reachable_ids(graph)
    if not reachable:
        return []
    data_models = {
        node.id for node in graph.nodes if node.kind is NodeKind.DATA_MODEL
    }
    sources = (
        {source.relative: source for source in files.all_files}
        if files is not None
        else {}
    )
    best: dict[str, int] = {}
    for edge in graph.edges:
        if edge.kind is not EdgeKind.QUERIES_TABLE or edge.source not in reachable:
            continue
        if edge.target not in data_models:
            continue
        label = edge.label.lower()
        if not re.match(r"^select(?:\b|\s)", label):
            continue
        if "bounded" in label:
            continue
        line = edge.line if edge.line is not None and edge.line >= 1 else 1
        file = normalize_relative_path(edge.file) or ""
        if not file:
            continue
        source = sources.get(file)
        if source is not None and _bounded_at_line(source, line):
            continue
        previous = best.get(file)
        if previous is None or line < previous:
            best[file] = line

    findings = [
        lens_finding(
            lens="boundaries",
            rule="unbounded-list-query",
            file=file,
            line=line,
            problem="this collection route executes a list query without a limit.",
        )
        for file, line in sorted(best.items())
    ]
    return findings[:_RULE_CAP]


def evaluate(
    graph: RepoGraph, *, files: FileIndex | None = None
) -> tuple[Finding, ...]:
    """Evaluate all boundaries rules in deterministic order."""
    findings: list[Finding] = [
        *_inconsistent_auth_findings(graph),
        *_client_db_findings(graph, files),
        *_unbounded_query_findings(graph, files),
    ]
    return tuple(
        sorted(
            findings,
            key=lambda item: (
                item.file or "",
                item.line or 0,
                item.canonical_rule_id,
            ),
        )
    )


__all__ = ["evaluate"]
