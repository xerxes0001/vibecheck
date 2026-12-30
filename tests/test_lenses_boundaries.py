"""Tests for the boundaries production lens."""

from __future__ import annotations

from pathlib import Path

from vibecheck.config import load_config
from vibecheck.filesystem import FileIndex, SourceFile, build_file_index
from vibecheck.graph.builder import build_edge_id, build_graph
from vibecheck.graph.models import (
    EdgeKind,
    GraphEdge,
    GraphNode,
    Layer,
    NodeKind,
    RepoGraph,
)
from vibecheck.ignore import load_ignore_matcher
from vibecheck.lenses.boundaries import evaluate
from vibecheck.models import Confidence, Severity

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "lenses" / "boundaries"


def _node(
    node_id: str,
    *,
    kind: NodeKind = NodeKind.SERVICE_MODULE,
    layer: Layer = Layer.LOGIC,
    file: str = "",
    label: str = "",
    line: int | None = None,
    role_summary: str = "",
) -> GraphNode:
    return GraphNode(
        id=node_id,
        kind=kind,
        layer=layer,
        label=label or file or node_id,
        file=file,
        line=line,
        role_summary=role_summary,
    )


def _edge(
    source: str,
    target: str,
    kind: EdgeKind,
    *,
    label: str = "",
    file: str = "",
    line: int | None = 1,
) -> GraphEdge:
    return GraphEdge(
        id=build_edge_id(source, kind, target),
        source=source,
        target=target,
        kind=kind,
        confidence=Confidence.HIGH,
        label=label,
        file=file,
        line=line,
    )


def _files(*items: str) -> FileIndex:
    sources: list[SourceFile] = []
    for index in range(0, len(items), 2):
        relative = items[index]
        text = items[index + 1]
        sources.append(
            SourceFile(
                path=Path("/repo") / relative,
                relative=relative,
                size=len(text.encode()),
                sha256="",
                text=text,
            )
        )
    return FileIndex(root=Path("/repo"), files=sources)


def _route_graph(*, guarded_path: str = "/api/me", open_method: str = "POST") -> RepoGraph:
    return RepoGraph(
        nodes=(
            _node("file:api.py", file="api.py"),
            _node(
                "route:api.py:1:/api/me",
                kind=NodeKind.API_ROUTE,
                layer=Layer.API,
                file="api.py",
                label="/api/me",
                line=1,
                role_summary="GET route handled by me",
            ),
            _node(
                f"route:api.py:5:{guarded_path}",
                kind=NodeKind.API_ROUTE,
                layer=Layer.API,
                file="api.py",
                label=guarded_path,
                line=5,
                role_summary=f"{open_method} route handled by create",
            ),
        ),
        edges=(
            _edge(
                "file:api.py",
                "route:api.py:1:/api/me",
                EdgeKind.HANDLES_ROUTE,
                label="GET",
                file="api.py",
                line=1,
            ),
            _edge(
                "route:api.py:1:/api/me",
                "route:api.py:1:/api/me",
                EdgeKind.GUARDED_BY_AUTH,
                label="login_required",
                file="api.py",
                line=1,
            ),
            _edge(
                "file:api.py",
                f"route:api.py:5:{guarded_path}",
                EdgeKind.HANDLES_ROUTE,
                label=open_method,
                file="api.py",
                line=5,
            ),
        ),
    )


def test_inconsistent_route_auth_requires_both_guarded_and_open_mutating() -> None:
    findings = evaluate(_route_graph())

    assert len(findings) == 1
    finding = findings[0]
    assert finding.canonical_rule_id == (
        "vibecheck.lens.boundaries.inconsistent-route-auth"
    )
    assert finding.severity is Severity.FIX_SOON
    assert finding.confidence is Confidence.MEDIUM
    assert finding.file == "api.py"
    assert finding.line == 5

    for method in ("PUT", "PATCH", "DELETE"):
        assert len(evaluate(_route_graph(open_method=method))) == 1

    assert evaluate(_route_graph(open_method="GET")) == ()

    all_open = RepoGraph(
        nodes=(
            _node(
                "route:api.py:1:/api/orders",
                kind=NodeKind.API_ROUTE,
                layer=Layer.API,
                file="api.py",
                label="/api/orders",
                line=1,
                role_summary="POST route handled by create",
            ),
        )
    )
    assert evaluate(all_open) == ()


def test_inconsistent_route_auth_uses_role_summary_and_caps_at_ten() -> None:
    nodes = [
        _node(
            "route:api.py:1:/api/me",
            kind=NodeKind.API_ROUTE,
            layer=Layer.API,
            file="api.py",
            label="/api/me",
            role_summary="GET route handled by me",
        )
    ]
    edges = [
        _edge(
            "route:api.py:1:/api/me",
            "route:api.py:1:/api/me",
            EdgeKind.GUARDED_BY_AUTH,
        )
    ]
    for index in range(12):
        route_id = f"route:api.py:{index + 2}:/api/item-{index}"
        nodes.append(
            _node(
                route_id,
                kind=NodeKind.API_ROUTE,
                layer=Layer.API,
                file="api.py",
                label=f"/api/item-{index}",
                line=index + 2,
                role_summary="POST route handled by create",
            )
        )
        edges.append(
            _edge(
                "route:api.py:1:/api/me",
                route_id,
                EdgeKind.IMPORTS,
            )
        )

    findings = evaluate(RepoGraph(nodes=tuple(nodes), edges=tuple(edges)))

    assert len(findings) == 10
    assert [finding.line for finding in findings] == list(range(2, 12))


def test_client_direct_db_import_is_detected_from_edges_and_source() -> None:
    graph = RepoGraph(
        nodes=(
            _node(
                "file:src/db.ts",
                kind=NodeKind.UI_COMPONENT,
                layer=Layer.CLIENT,
                file="src/db.ts",
            ),
        ),
        edges=(
            _edge(
                "file:src/db.ts",
                "file:missing.ts",
                EdgeKind.IMPORTS,
                label="@supabase/supabase-js",
                file="src/db.ts",
                line=3,
            ),
        ),
    )
    findings = evaluate(graph)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.canonical_rule_id == (
        "vibecheck.lens.boundaries.client-direct-db-import"
    )
    assert finding.severity is Severity.FIX_NOW
    assert finding.confidence is Confidence.HIGH
    assert finding.file == "src/db.ts"
    assert finding.line == 3

    config = load_config(FIXTURE)
    matcher = load_ignore_matcher(FIXTURE, config)
    index = build_file_index(FIXTURE, config=config, matcher=matcher)
    fixture_graph = build_graph(index, config=config)
    fixture_findings = evaluate(fixture_graph, files=index)
    assert any(
        item.canonical_rule_id
        == "vibecheck.lens.boundaries.client-direct-db-import"
        and item.file == "src/App.tsx"
        and item.line == 1
        for item in fixture_findings
    )


def test_client_direct_db_import_skips_server_public_env_and_strings() -> None:
    client = _node(
        "file:src/config.ts",
        kind=NodeKind.UI_COMPONENT,
        layer=Layer.CLIENT,
        file="src/config.ts",
    )
    server = _node("file:server/db.ts", file="server/db.ts")
    safe_files = _files(
        "src/config.ts",
        'const url = import.meta.env.VITE_DATABASE_URL;\n'
        'const key = import.meta.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;\n'
        'const label = "mongoose";\n'
        '// import pg from "pg";\n',
    )
    safe_graph = RepoGraph(
        nodes=(client, server),
        edges=(
            _edge(
                "file:server/db.ts",
                "file:missing.ts",
                EdgeKind.IMPORTS,
                label="mongoose",
                file="server/db.ts",
                line=2,
            ),
        ),
    )
    assert evaluate(safe_graph, files=safe_files) == ()

    unsafe_files = _files(
        "src/config.ts",
        'const importName = "pg";\n'
        'import mysql from "mysql2";\n'
        'const url = process.env.DATABASE_URL;\n',
    )
    findings = evaluate(RepoGraph(nodes=(client,)), files=unsafe_files)

    assert len(findings) == 1
    assert findings[0].line == 2
    assert findings[0].canonical_rule_id == (
        "vibecheck.lens.boundaries.client-direct-db-import"
    )


def test_client_direct_db_import_allows_vite_env_only_and_caps() -> None:
    nodes = [
        _node(
            f"file:src/client-{index}.tsx",
            kind=NodeKind.UI_COMPONENT,
            layer=Layer.CLIENT,
            file=f"src/client-{index}.tsx",
        )
        for index in range(12)
    ]
    files = _files(
        *(
            item
            for index in range(12)
            for item in (
                f"src/client-{index}.tsx",
                'import pg from "pg";\n',
            )
        )
    )
    findings = evaluate(RepoGraph(nodes=tuple(nodes)), files=files)
    assert len(findings) == 10

    public_only = _files(
        "src/client-0.tsx",
        "const url = import.meta.env.VITE_DATABASE_URL;\n",
    )
    assert evaluate(RepoGraph(nodes=(nodes[0],)), files=public_only) == ()


def _query_graph(
    *,
    route_path: str = "/api/users",
    query_label: str = "select users",
    query_file: str = "service.py",
    imported: bool = True,
    include_route: bool = True,
) -> RepoGraph:
    nodes = [
        _node("file:api.py", file="api.py"),
        _node(f"file:{query_file}", file=query_file),
        _node(
            "table:users",
            kind=NodeKind.DATA_MODEL,
            layer=Layer.DATA,
            file="db.sql",
            label="users",
        ),
    ]
    edges = []
    if include_route:
        nodes.append(
            _node(
                f"route:api.py:4:{route_path}",
                kind=NodeKind.API_ROUTE,
                layer=Layer.API,
                file="api.py",
                label=route_path,
                line=4,
            )
        )
        if imported:
            edges.append(
                _edge(
                    "file:api.py",
                    f"file:{query_file}",
                    EdgeKind.IMPORTS,
                    file="api.py",
                    line=2,
                )
            )
    edges.append(
        _edge(
            f"file:{query_file}",
            "table:users",
            EdgeKind.QUERIES_TABLE,
            label=query_label,
            file=query_file,
            line=8,
        )
    )
    return RepoGraph(nodes=tuple(nodes), edges=tuple(edges))


def test_unbounded_list_query_is_route_scoped_and_parameterized_exempt() -> None:
    findings = evaluate(_query_graph(route_path="/api/users"))
    assert len(findings) == 1
    finding = findings[0]
    assert finding.canonical_rule_id == (
        "vibecheck.lens.boundaries.unbounded-list-query"
    )
    assert finding.severity is Severity.FIX_SOON
    assert finding.confidence is Confidence.LOW
    assert finding.file == "service.py"
    assert finding.line == 8

    assert evaluate(_query_graph(route_path="/api/users/{id}")) == ()
    assert evaluate(_query_graph(route_path="/api/users/:id")) == ()
    assert evaluate(_query_graph(include_route=False)) == ()
    assert evaluate(_query_graph(imported=False)) == ()


def test_unbounded_list_query_skips_bounded_and_non_select_queries() -> None:
    assert evaluate(_query_graph(query_label="select users (bounded)")) == ()
    assert evaluate(_query_graph(query_label="insert users")) == ()

    bounded_files = _files(
        "api.py",
        "from service import list_users\n",
        "service.py",
        "def list_users():\n"
        "\n\n\n\n\n\n"
        "    return db.execute('select * from users').limit(50)\n",
    )
    assert evaluate(_query_graph(), files=bounded_files) == ()

    limit_files = _files(
        "api.py",
        "from service import list_users\n",
        "service.py",
        "def list_users(db):\n"
        "\n\n\n\n\n\n"
        "    return db.execute('SELECT * FROM users LIMIT 50')\n",
    )
    assert evaluate(_query_graph(), files=limit_files) == ()


def test_unbounded_list_query_groups_per_file_sorts_and_caps() -> None:
    graph = _query_graph()
    query_edges = [
        edge for edge in graph.edges if edge.kind is EdgeKind.QUERIES_TABLE
    ]
    assert len(query_edges) == 1
    assert evaluate(graph)[0].file == "service.py"

    nodes = [_node("file:api.py", file="api.py")]
    edges = []
    for index in range(12):
        route_path = f"/api/items-{index}"
        service_file = f"service-{index}.py"
        nodes.extend(
            (
                _node(f"file:{service_file}", file=service_file),
                _node(
                    f"route:api.py:{index + 1}:{route_path}",
                    kind=NodeKind.API_ROUTE,
                    layer=Layer.API,
                    file="api.py",
                    label=route_path,
                    line=index + 1,
                ),
                _node(
                    f"table:items-{index}",
                    kind=NodeKind.DATA_MODEL,
                    layer=Layer.DATA,
                    file="db.sql",
                ),
            )
        )
        edges.extend(
            (
                _edge(
                    "file:api.py",
                    f"file:{service_file}",
                    EdgeKind.IMPORTS,
                    file="api.py",
                    line=1,
                ),
                _edge(
                    f"file:{service_file}",
                    f"table:items-{index}",
                    EdgeKind.QUERIES_TABLE,
                    label="select items",
                    file=service_file,
                    line=3,
                ),
            )
        )
    findings = evaluate(RepoGraph(nodes=tuple(nodes), edges=tuple(edges)))
    assert len(findings) == 10
