"""Node IDs, classification, registries, and node/edge builders."""

from __future__ import annotations

import ast
from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import PurePosixPath

from vibecheck.filesystem import FileIndex, SourceFile
from vibecheck.graph.canonical import canonical_graph_text
from vibecheck.graph.edge_builder import build_edge_id
from vibecheck.graph.extractors.deploy import is_dockerfile
from vibecheck.graph.extractors.js_lexer import iter_tokens
from vibecheck.graph.extractors.python import parse_python, python_script_files
from vibecheck.graph.models import (
    EDGE_LABEL_MAX,
    EXPORT_LIMIT,
    NODE_LABEL_MAX,
    NODE_ROLE_MAX,
    EdgeKind,
    GraphEdge,
    GraphNode,
    Layer,
    NodeKind,
)
from vibecheck.models import Confidence, normalize_relative_path

_ENTRYPOINTS = {
    "app.py", "main.py", "__main__.py", "server.py", "manage.py", "wsgi.py", "asgi.py",
    "index.js", "index.ts", "index.jsx", "index.tsx",
}
_INFRA_NAMES = {
    "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
    "bun.lock", "bun.lockb", "pyproject.toml", "uv.lock", "poetry.lock",
    "pipfile", "pipfile.lock", "requirements.txt", "vercel.json",
    "netlify.toml", "railway.json", "fly.toml", "render.yaml", "procfile",
    "database.rules.json", ".vibecheckignore", ".gitignore", ".dockerignore",
}
_SKIPPED_SUFFIXES = {".md", ".rst", ".png", ".jpg", ".jpeg", ".gif", ".pdf"}
_JS_SUFFIXES = {".js", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".mjs", ".cjs"}
_UI_SUFFIXES = {".jsx", ".tsx", ".vue", ".svelte"}
def build_node_id(kind: NodeKind, *, file: str = "", line: int | None = None, key: str = "") -> str:
    """Return the deterministic base ID for one graph node."""
    normalized = canonical_graph_text(normalize_relative_path(file) or "")
    line_value = line if line is not None and line >= 1 else 1
    canonical_key = canonical_graph_text(key)
    if kind is NodeKind.ENTRYPOINT:
        return f"entry:{normalized}"
    if kind in {NodeKind.UI_PAGE, NodeKind.UI_COMPONENT, NodeKind.SERVICE_MODULE}:
        return f"file:{normalized}"
    if kind is NodeKind.API_ROUTE:
        return f"route:{normalized}:{line_value}:{canonical_key}"
    if kind is NodeKind.DATA_MODEL:
        if not canonical_key:
            return f"file:{normalized}"
        return canonical_key if canonical_key.startswith(("table:", "model:")) else f"model:{normalized}:{canonical_key}"
    if kind is NodeKind.EXTERNAL_SERVICE:
        return f"external:{canonical_key.lower()}"
    if kind is NodeKind.ENV_VAR:
        return f"env:{canonical_key}"
    return f"config:{normalized}"


def _timestamp() -> str:
    return datetime.now(UTC).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def _bounded(text: str, limit: int) -> str:
    return canonical_graph_text(text, limit=limit)


def _canonical_path(file: str) -> str:
    return canonical_graph_text(normalize_relative_path(file) or "")


def _should_index_file(source: SourceFile) -> bool:
    name = source.path.name.lower()
    if name in {".env", ".env.example", ".env.sample", ".env.template"}:
        return False
    suffix = source.path.suffix.lower()
    return suffix not in _SKIPPED_SUFFIXES


def _python_exports(tree: ast.Module | None) -> tuple[str, ...]:
    if tree is None:
        return ()
    names: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            names.add(node.name)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Name):
                    names.add(target.id)
    return tuple(sorted(names)[:EXPORT_LIMIT])


def _exports_for(
    source: SourceFile, python_exports: Mapping[str, tuple[str, ...]] | None = None
) -> tuple[str, ...]:
    if source.path.suffix.lower() == ".py":
        if python_exports is not None:
            return python_exports[source.relative]
        return _python_exports(parse_python(source))
    names: set[str] = set()
    if source.path.suffix.lower() in _JS_SUFFIXES:
        tokens = list(iter_tokens(source.text))
        for index, token in enumerate(tokens):
            if token.kind != "identifier" or token.value != "export":
                continue
            cursor = index + 1
            if cursor < len(tokens) and tokens[cursor].value == "default":
                cursor += 1
            if cursor < len(tokens) and tokens[cursor].value in {"function", "class", "const", "let", "var"}:
                cursor += 1
                if cursor < len(tokens) and tokens[cursor].kind == "identifier":
                    names.add(tokens[cursor].value)
            elif cursor < len(tokens) and tokens[cursor].value == "{":
                while cursor + 1 < len(tokens) and tokens[cursor].value != "}":
                    cursor += 1
                    if tokens[cursor].kind == "identifier":
                        names.add(tokens[cursor].value)
    return tuple(sorted(names)[:EXPORT_LIMIT])


def _is_next_page(relative: str) -> bool:
    path = PurePosixPath(relative)
    lowered = relative.replace("\\", "/").lower()
    if "/api/" in f"/{lowered}":
        return False
    if path.name.startswith("page."):
        return True
    return "/pages/" in f"/{lowered}" and path.suffix.lower() in _JS_SUFFIXES


def _classify_file(
    source: SourceFile, route_files: set[str], scripts: set[str]
) -> tuple[NodeKind, Layer]:
    relative, name, suffix = source.relative.replace("\\", "/"), source.path.name.lower(), source.path.suffix.lower()
    if (is_dockerfile(relative) or name in _INFRA_NAMES or name.startswith(".env")
            or relative.startswith(".github/workflows/")
            or name.endswith((".config.js", ".config.ts", ".rules"))
            or name in {"tsconfig.json", "vite.config.ts", "next.config.js"}
            or name == "database.rules.json"):
        return NodeKind.INFRA_CONFIG, Layer.INFRA
    if suffix in {".sql", ".prisma"}:
        return NodeKind.DATA_MODEL, Layer.DATA
    entrypoint = name in _ENTRYPOINTS or relative in scripts
    kind = NodeKind.ENTRYPOINT if entrypoint else NodeKind.SERVICE_MODULE
    if relative in route_files:
        return kind, Layer.API
    if _is_next_page(relative):
        return NodeKind.UI_PAGE, Layer.CLIENT
    if suffix in _UI_SUFFIXES:
        return NodeKind.UI_COMPONENT, Layer.CLIENT
    if suffix in _JS_SUFFIXES:
        browser_apis = {
            "Document", "Element", "HTMLElement",
            "addEventListener", "alert", "createRoot", "document",
            "localStorage", "querySelector", "sessionStorage", "window",
        }
        browser_path = any(
            part.lower() in {"browser", "client", "frontend", "public", "static"}
            for part in PurePosixPath(relative).parts[:-1]
        )
        browser_call = any(
            token.kind == "identifier" and token.value in browser_apis
            for token in iter_tokens(source.text)
        )
        if browser_path or browser_call:
            return NodeKind.SERVICE_MODULE, Layer.CLIENT
    if "/api/" in f"/{relative.lower()}":
        return kind, Layer.API
    return kind, Layer.LOGIC


def _role_for(kind: NodeKind, framework: str = "", layer: Layer | None = None) -> str:
    roles = {
        NodeKind.ENTRYPOINT: "Application entrypoint", NodeKind.UI_PAGE: "Client page",
        NodeKind.UI_COMPONENT: "Client UI component", NodeKind.DATA_MODEL: "Data model",
        NodeKind.EXTERNAL_SERVICE: "External service", NodeKind.ENV_VAR: "Environment variable",
        NodeKind.INFRA_CONFIG: "Infrastructure or project configuration",
    }
    if kind is NodeKind.API_ROUTE:
        return f"{framework or 'HTTP'} API route"
    if kind is NodeKind.SERVICE_MODULE and layer is Layer.CLIENT:
        return "Browser client script"
    return roles.get(kind, "Service module")

class _NodeRegistry:
    def __init__(self) -> None:
        self.nodes: list[GraphNode] = []
        self.ids: set[str] = set()
        self.existing: dict[str, GraphNode] = {}

    def add_unique(self, base_id: str, make: Callable[[str], GraphNode]) -> GraphNode:
        node_id, suffix = base_id, 2
        while node_id in self.ids:
            node_id = f"{base_id}#{suffix}"
            suffix += 1
        node = make(node_id)
        self.nodes.append(node)
        self.ids.add(node.id)
        self.existing[node.id] = node
        return node

    def ensure(self, base_id: str, make: Callable[[str], GraphNode]) -> GraphNode:
        found = self.existing.get(base_id)
        if found is not None:
            return found
        node = make(base_id)
        self.nodes.append(node)
        self.ids.add(node.id)
        self.existing[node.id] = node
        return node


def build_file_nodes(
    index: FileIndex,
    route_files: set[str],
    env_by_file: Mapping[str, list[str]],
    *,
    python_exports: Mapping[str, tuple[str, ...]] | None = None,
) -> tuple[_NodeRegistry, dict[str, str]]:
    registry, file_node_ids = _NodeRegistry(), {}
    scripts = python_script_files(index)
    for source in index.all_files:
        if not _should_index_file(source):
            continue
        kind, layer = _classify_file(source, route_files, scripts)
        base_id = build_node_id(kind, file=source.relative)
        canonical_file = _canonical_path(source.relative)
        exports = tuple(canonical_graph_text(name) for name in _exports_for(source, python_exports))
        env_names = tuple(sorted(canonical_graph_text(name) for name in env_by_file.get(source.relative, ())))
        node = registry.add_unique(
            base_id,
            lambda node_id, source=source, kind=kind, layer=layer, exports=exports, canonical_file=canonical_file, env_names=env_names: GraphNode(
                id=node_id, kind=kind, layer=layer,
                label=_bounded(source.relative, NODE_LABEL_MAX), file=canonical_file,
                role_summary=_bounded(_role_for(kind, layer=layer), NODE_ROLE_MAX),
                exports=exports, env_reads=env_names,
            ),
        )
        file_node_ids[source.relative] = node.id
    return registry, file_node_ids


def _route_edge(source_id: str, target_id: str, kind: EdgeKind, label: str, file: str, line: int) -> GraphEdge:
    return GraphEdge(
        id=build_edge_id(source_id, kind, target_id), source=source_id,
        target=target_id, kind=kind, confidence=Confidence.HIGH,
        label=_bounded(label, EDGE_LABEL_MAX), file=file, line=line,
    )


def build_route_nodes(routes: Sequence[object], registry: _NodeRegistry, file_node_ids: dict[str, str]) -> tuple[dict[str, list[str]], list[GraphEdge]]:
    route_ids: dict[str, list[str]] = defaultdict(list)
    raw_edges: list[GraphEdge] = []
    for route in routes:
        base_id = build_node_id(NodeKind.API_ROUTE, file=route.file, line=route.line, key=route.path)
        method_text = ",".join(route.methods)
        role = f"{method_text} route handled by {route.handler_symbol or 'anonymous'} ({route.framework})"
        canonical_file = _canonical_path(route.file)
        node = registry.add_unique(
            base_id,
            lambda node_id, route=route, role=role, canonical_file=canonical_file: GraphNode(
                id=node_id, kind=NodeKind.API_ROUTE, layer=Layer.API,
                label=_bounded(route.path, NODE_LABEL_MAX), file=canonical_file,
                line=route.line, role_summary=_bounded(role, NODE_ROLE_MAX), exports=(),
            ),
        )
        route_ids[route.path].append(node.id)
        source_id = file_node_ids.get(route.file)
        if source_id is not None:
            raw_edges.append(_route_edge(source_id, node.id, EdgeKind.HANDLES_ROUTE, method_text, canonical_file, route.line))
        if route.guards:
            raw_edges.append(_route_edge(node.id, node.id, EdgeKind.GUARDED_BY_AUTH, ", ".join(route.guards), canonical_file, route.line))
    return route_ids, raw_edges


def build_env_edges(env_reads: Sequence[object], registry: _NodeRegistry, file_node_ids: dict[str, str]) -> list[GraphEdge]:
    raw_edges: list[GraphEdge] = []
    for read in env_reads:
        canonical_env = canonical_graph_text(read.name)
        canonical_file = _canonical_path(read.file)
        node = registry.ensure(
            build_node_id(NodeKind.ENV_VAR, key=read.name),
            lambda node_id, read=read, canonical_env=canonical_env, canonical_file=canonical_file: GraphNode(
                id=node_id, kind=NodeKind.ENV_VAR, layer=Layer.EXTERNAL,
                label=_bounded(read.name, NODE_LABEL_MAX), file=canonical_file,
                line=read.line, role_summary=_role_for(NodeKind.ENV_VAR),
                env_reads=(canonical_env,),
            ),
        )
        source_id = file_node_ids.get(read.file)
        if source_id is not None:
            raw_edges.append(_route_edge(source_id, node.id, EdgeKind.READS_ENV, read.name, canonical_file, read.line))
    return raw_edges


def build_service_edges(service_calls: Sequence[object], registry: _NodeRegistry, file_node_ids: dict[str, str]) -> list[GraphEdge]:
    raw_edges: list[GraphEdge] = []
    for call in service_calls:
        normalized_service = canonical_graph_text(call.service).lower() or "unknown"
        canonical_file = _canonical_path(call.file)
        node = registry.ensure(
            build_node_id(NodeKind.EXTERNAL_SERVICE, key=normalized_service),
            lambda node_id, service=normalized_service, call=call, canonical_file=canonical_file: GraphNode(
                id=node_id, kind=NodeKind.EXTERNAL_SERVICE, layer=Layer.EXTERNAL,
                label=_bounded(service, NODE_LABEL_MAX), file=canonical_file,
                line=call.line, role_summary=_role_for(NodeKind.EXTERNAL_SERVICE),
            ),
        )
        timeout = str(call.timeout_seconds) if call.timeout_seconds is not None else "none"
        label = f"{call.service} ({call.callee}; timeout={timeout})"
        source_id = file_node_ids.get(call.file)
        if source_id is not None:
            edge = _route_edge(source_id, node.id, EdgeKind.CALLS_EXTERNAL, label, canonical_file, call.line)
            raw_edges.append(GraphEdge(
                id=edge.id, source=edge.source, target=edge.target, kind=edge.kind,
                confidence=call.confidence, label=edge.label, file=edge.file, line=edge.line,
            ))
    return raw_edges


def _queries_edge(source_id: str, target_id: str, label: str, file: str, line: int) -> GraphEdge:
    return _route_edge(source_id, target_id, EdgeKind.QUERIES_TABLE, label, file, line)


def build_database_edges(db_tables: Sequence[object], db_queries: Sequence[object], registry: _NodeRegistry, file_node_ids: dict[str, str]) -> list[GraphEdge]:
    raw_edges: list[GraphEdge] = []
    tables_by_name: dict[str, str] = {}
    for table in db_tables:
        base_id = (
            build_node_id(NodeKind.DATA_MODEL, file=table.file, key=table.name)
            if table.source == "prisma"
            else build_node_id(NodeKind.DATA_MODEL, key=f"table:{table.schema}.{table.name}" if table.schema else f"table:{table.name}")
        )
        node = registry.add_unique(
            base_id,
            lambda node_id, table=table: GraphNode(
                id=node_id, kind=NodeKind.DATA_MODEL, layer=Layer.DATA,
                label=_bounded(table.name, NODE_LABEL_MAX), file=_canonical_path(table.file),
                line=table.line, role_summary=_role_for(NodeKind.DATA_MODEL),
            ),
        )
        tables_by_name.setdefault(table.name.casefold(), node.id)

    for query in db_queries:
        source_id = file_node_ids.get(query.file)
        if source_id is None:
            continue
        canonical_file = _canonical_path(query.file)
        for table_name in query.tables:
            target_id = tables_by_name.get(table_name.casefold())
            if target_id is None:
                node = registry.ensure(
                    build_node_id(NodeKind.DATA_MODEL, key=f"table:{table_name}"),
                    lambda node_id, table_name=table_name, query=query, canonical_file=canonical_file: GraphNode(
                        id=node_id, kind=NodeKind.DATA_MODEL, layer=Layer.DATA,
                        label=_bounded(table_name, NODE_LABEL_MAX), file=canonical_file,
                        line=query.line, role_summary=_role_for(NodeKind.DATA_MODEL),
                    ),
                )
                target_id = node.id
                tables_by_name[table_name.casefold()] = target_id
            label = f"{query.operation} {table_name}" + (" (bounded)" if query.bounded else "")
            raw_edges.append(_queries_edge(source_id, target_id, label, canonical_file, query.line))
    return raw_edges


def build_infra_nodes(deploy_configs: Sequence[object], ci_configs: Sequence[object], registry: _NodeRegistry, file_node_ids: dict[str, str]) -> None:
    for deploy in (*deploy_configs, *ci_configs):
        if deploy.file in file_node_ids:
            continue
        node = registry.ensure(
            build_node_id(NodeKind.INFRA_CONFIG, file=deploy.file),
            lambda node_id, deploy=deploy: GraphNode(
                id=node_id, kind=NodeKind.INFRA_CONFIG, layer=Layer.INFRA,
                label=_bounded(deploy.file, NODE_LABEL_MAX),
                file=_canonical_path(deploy.file),
                role_summary=_role_for(NodeKind.INFRA_CONFIG),
            ),
        )
        file_node_ids[deploy.file] = node.id
