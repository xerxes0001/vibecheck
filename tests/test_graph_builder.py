from __future__ import annotations

import ast
import dataclasses
import json
from pathlib import Path

import pytest

from vibecheck.filesystem import FileIndex
from vibecheck.graph.builder import (
    build_edge_id,
    build_graph,
    build_node_id,
    validate_graph,
)
from vibecheck.graph.models import (
    EdgeKind,
    Layer,
    NodeKind,
    RepoGraph,
    repo_graph_to_dict,
    repo_graph_to_json,
)
from vibecheck.models import Confidence, Finding, FindingCategory, Severity
from vibecheck.redaction import redact_payload

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "graph" / "simple"


def _node(graph: RepoGraph, node_id: str):
    return next(node for node in graph.nodes if node.id == node_id)


def test_stable_node_and_edge_ids_follow_the_frozen_contract() -> None:
    assert build_node_id(NodeKind.ENTRYPOINT, file="./app.py") == "entry:app.py"
    assert build_node_id(NodeKind.UI_PAGE, file="src/Page.tsx") == "file:src/Page.tsx"
    assert build_node_id(
        NodeKind.API_ROUTE, file="app.py", line=7, key="/api/users"
    ) == "route:app.py:7:/api/users"
    assert build_node_id(
        NodeKind.DATA_MODEL, file="prisma/schema.prisma", key="User"
    ) == "model:prisma/schema.prisma:User"
    assert build_node_id(
        NodeKind.DATA_MODEL, key="table:public.users"
    ) == "table:public.users"
    assert build_node_id(NodeKind.EXTERNAL_SERVICE, key="OpenAI") == "external:openai"
    assert build_node_id(NodeKind.ENV_VAR, key="API_KEY") == "env:API_KEY"
    assert build_node_id(NodeKind.INFRA_CONFIG, file="Dockerfile") == "config:Dockerfile"
    assert (
        build_edge_id("file:a.ts", EdgeKind.CALLS_API, "route:b.py")
        == "e:file:a.ts|calls_api|route:b.py"
    )


def test_builder_assembles_resolved_nodes_and_edges() -> None:
    graph = build_graph(FIXTURE)

    validate_graph(graph)
    ids = {node.id for node in graph.nodes}
    assert len(ids) == len(graph.nodes)
    assert graph.schema_version == "2.1"
    assert graph.metrics.node_count == len(graph.nodes)
    assert graph.metrics.edge_count == len(graph.edges)
    assert all(node.file for node in graph.nodes if node.kind not in {
        NodeKind.EXTERNAL_SERVICE,
        NodeKind.ENV_VAR,
    })

    route = next(
        node
        for node in graph.nodes
        if node.kind is NodeKind.API_ROUTE and node.file == "app.py"
    )
    assert route.id == f"route:app.py:{route.line}:/api/users"
    assert route.layer is Layer.API
    assert _node(graph, "file:src/web/App.tsx").kind in {
        NodeKind.UI_PAGE,
        NodeKind.UI_COMPONENT,
    }
    assert "env:OPENAI_API_KEY" in ids
    assert "external:openai" in ids
    assert "config:Dockerfile" in ids

    assert any(
        edge.source == "file:src/web/App.tsx"
        and edge.target == route.id
        and edge.kind is EdgeKind.CALLS_API
        for edge in graph.edges
    )
    assert any(
        edge.source == "file:db.py"
        and edge.target == "env:OPENAI_API_KEY"
        and edge.kind is EdgeKind.READS_ENV
        for edge in graph.edges
    )
    assert any(
        edge.source == "file:db.py"
        and edge.target == "external:openai"
        and edge.kind is EdgeKind.CALLS_EXTERNAL
        for edge in graph.edges
    )
    assert any(
        edge.source == "entry:app.py"
        and edge.target == "file:db.py"
        and edge.kind is EdgeKind.IMPORTS
        for edge in graph.edges
    )
    assert any(
        edge.source == "file:src/web/App.tsx"
        and edge.target == "file:src/web/api.ts"
        and edge.kind is EdgeKind.IMPORTS
        for edge in graph.edges
    )
    assert any(
        edge.source == "entry:app.py"
        and edge.target == route.id
        and edge.kind is EdgeKind.HANDLES_ROUTE
        for edge in graph.edges
    )


def test_builder_parses_each_python_file_at_most_twice(tmp_path, monkeypatch):
    sources = {"valid.py": "def run(): return 1\n", "broken.py": "def broken(\n"}
    for name, text in sources.items():
        (tmp_path / name).write_text(text)

    counts = dict.fromkeys(sources, 0)
    parse = ast.parse

    def counted_parse(source, filename="<unknown>", *args, **kwargs):
        if filename in counts:
            counts[filename] += 1
        return parse(source, filename, *args, **kwargs)

    monkeypatch.setattr(ast, "parse", counted_parse)
    build_graph(tmp_path)
    assert all(1 <= count <= 2 for count in counts.values()), counts


def test_builder_resolves_later_django_urls_and_refreshes_after_edits(tmp_path):
    for path, env in [("users", "OLD_NAME"), ("teams", "NEW_NAME")]:
        (tmp_path / "handlers.py").write_text(
            f'import os\ndef detail(request):\n    return os.getenv("{env}")\n'
        )
        (tmp_path / "urls.py").write_text(
            "from django.urls import path\nimport handlers\n"
            f'urlpatterns = [path("{path}/", handlers.detail)]\n'
        )

        graph = build_graph(tmp_path)
        assert [n.id for n in graph.nodes if n.kind is NodeKind.API_ROUTE] == [
            f"route:handlers.py:2:/{path}"
        ]
        handler = _node(graph, "file:handlers.py")
        assert handler.exports == ("detail",)
        assert handler.env_reads == (env,)
        imports = [e for e in graph.edges if e.kind is EdgeKind.IMPORTS]
        assert [(e.source, e.target, e.line) for e in imports] == [("file:urls.py", handler.id, 2)]


def test_python_launchers_lead_reading_order_and_preserve_imports(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[project.scripts]\nexample = "example.cli:main"\n', encoding="utf-8"
    )
    package = tmp_path / "src" / "example"
    package.mkdir(parents=True)
    (package / "__main__.py").write_text("from example.cli import main\nmain()\n")
    (package / "cli.py").write_text(
        'from example.core import run\n__all__ = ["main"]\ndef main(): return run()\n'
    )
    (package / "core.py").write_text("def run(): return 0\n")

    graph = build_graph(tmp_path)
    launchers = {"entry:src/example/cli.py", "entry:src/example/__main__.py"}
    assert {node.id for node in graph.nodes if node.kind is NodeKind.ENTRYPOINT} == launchers
    assert {step.node_id for step in graph.reading_order[:2]} == launchers
    assert next(step.symbol for step in graph.reading_order if step.file.endswith("/cli.py")) == "main"
    assert any(
        edge.source == "entry:src/example/__main__.py" and edge.target == "entry:src/example/cli.py"
        for edge in graph.edges
    )


def test_scripts_are_scoped_to_their_manifest_and_ambiguous_targets_are_skipped(tmp_path):
    project = tmp_path / "desktop"
    (project / "widget").mkdir(parents=True)
    (project / "src").mkdir()
    (project / "pyproject.toml").write_text(
        '[project.gui-scripts]\nview = "widget:launch"\nother = "cli:run"\n'
        'invalid = "../unrelated:run"\nmissing = "absent:run"\n'
    )
    for path in ("widget.py", "unrelated.py", "desktop/widget/__init__.py",
                 "desktop/cli.py", "desktop/src/cli.py"):
        (tmp_path / path).write_text("def launch(): return 0\n")

    graph = build_graph(tmp_path)
    assert [node.file for node in graph.nodes if node.kind is NodeKind.ENTRYPOINT] == [
        "desktop/widget/__init__.py"
    ]


@pytest.mark.parametrize("manifest", ["[broken", 'project = 1', '[project]\nscripts = 1'])
def test_invalid_script_metadata_does_not_promote_cli_files(tmp_path, manifest):
    (tmp_path / "pyproject.toml").write_text(manifest)
    (tmp_path / "cli.py").write_text("def run(): return 0\n")
    assert _node(build_graph(tmp_path), "file:cli.py").kind is NodeKind.SERVICE_MODULE


def test_builder_deduplicates_observations_and_sorts_output() -> None:
    graph = build_graph(FIXTURE)

    assert len({edge.id for edge in graph.edges}) == len(graph.edges)
    calls = [
        edge
        for edge in graph.edges
        if edge.source == "file:src/web/App.tsx"
        and edge.kind is EdgeKind.CALLS_API
    ]
    assert len(calls) == 1
    assert [node.id for node in graph.nodes] == sorted(
        [node.id for node in graph.nodes],
        key=lambda node_id: (
            list(NodeKind).index(_node(graph, node_id).kind),
            node_id,
        ),
    )
    edge_order = {
        EdgeKind.IMPORTS: 0,
        EdgeKind.HANDLES_ROUTE: 1,
        EdgeKind.CALLS_API: 2,
        EdgeKind.QUERIES_TABLE: 3,
        EdgeKind.CALLS_EXTERNAL: 4,
        EdgeKind.READS_ENV: 5,
        EdgeKind.GUARDED_BY_AUTH: 6,
        EdgeKind.CONFIGURED_BY: 7,
    }
    assert [
        (edge.source, edge_order[edge.kind], edge.target) for edge in graph.edges
    ] == sorted(
        (edge.source, edge_order[edge.kind], edge.target) for edge in graph.edges
    )


def test_builder_is_deterministic_and_accepts_an_existing_index() -> None:
    first = build_graph(FIXTURE)
    second = build_graph(FIXTURE)

    assert dataclasses.replace(first, generated_at="") == dataclasses.replace(
        second, generated_at=""
    )

    from vibecheck.config import load_config
    from vibecheck.filesystem import build_file_index
    from vibecheck.ignore import load_ignore_matcher

    config = load_config(FIXTURE)
    matcher = load_ignore_matcher(FIXTURE, config)
    index = build_file_index(FIXTURE, config=config, matcher=matcher)
    from_index = build_graph(index, config=config)
    assert dataclasses.replace(first, generated_at="") == dataclasses.replace(
        from_index, generated_at=""
    )


def test_builder_propagates_incomplete_and_validates_edges() -> None:
    index = FileIndex(
        root=FIXTURE,
        files=(),
        warnings=("limited",),
        incomplete=True,
    )
    graph = build_graph(index)

    assert graph.incomplete is True
    assert graph.metrics.incomplete is True
    assert graph.metrics.warnings == ("limited",)

    full_graph = build_graph(FIXTURE)
    dangling = dataclasses.replace(
        full_graph,
        nodes=(
            dataclasses.replace(
                full_graph.nodes[0],
                line=1,
            ),
        ),
        edges=(),
        flows=(),
        reading_order=(),
        clusters=(),
        metrics=dataclasses.replace(
            full_graph.metrics,
            node_count=1,
            edge_count=0,
            cluster_count=0,
            flow_count=0,
        ),
    )
    validate_graph(dangling)

    from vibecheck.graph.models import GraphEdge, GraphNode

    node = GraphNode(
        id="file:a.py",
        kind=NodeKind.SERVICE_MODULE,
        layer=Layer.LOGIC,
        label="a.py",
        file="a.py",
    )
    broken = dataclasses.replace(
        graph,
        nodes=(node,),
        edges=(
            GraphEdge(
                id="e:file:a.py|imports|file:missing.py",
                source="file:a.py",
                target="file:missing.py",
                kind=EdgeKind.IMPORTS,
                confidence=Confidence.HIGH,
            ),
        ),
        metrics=dataclasses.replace(
            graph.metrics,
            node_count=1,
            edge_count=1,
        ),
    )
    with pytest.raises(ValueError, match="endpoint"):
        validate_graph(broken)


def test_builder_redacts_provider_tokens_in_all_graph_serializations(tmp_path):
    secret = "AKIA1234567890B3VC"
    source_file = tmp_path / f"{secret}.py"
    source_file.write_text(
        "from fastapi import FastAPI\n"
        "import openai\n"
        "app = FastAPI()\n"
        "\n"
        f"def {secret}():\n"
        "    return None\n"
        "\n"
        f"@app.post('/api/{secret}')\n"
        "def chat():\n"
        "    return openai.responses.create(input='x')\n",
        encoding="utf-8",
    )
    (tmp_path / "client.ts").write_text(
        f'fetch("/api/{secret}");\n',
        encoding="utf-8",
    )

    graph = build_graph(tmp_path)
    serialized = (
        repo_graph_to_json(graph),
        json.dumps(redact_payload(repo_graph_to_dict(graph))),
        repr(graph),
    )

    assert all(secret not in payload for payload in serialized)
    route = next(node for node in graph.nodes if node.kind is NodeKind.API_ROUTE)
    assert secret not in route.id
    assert secret not in route.file
    assert any(edge.kind is EdgeKind.CALLS_API and edge.target == route.id for edge in graph.edges)


def test_build_graph_applies_findings_before_ranking_reading_order(tmp_path):
    (tmp_path / "a.py").write_text("def alpha():\n    return 1\n", encoding="utf-8")
    (tmp_path / "b.py").write_text("def beta():\n    return 2\n", encoding="utf-8")
    finding = Finding(
        id="finding-b",
        file="b.py",
        line=1,
        severity=Severity.FIX_NOW,
        category=FindingCategory.QUALITY,
        title="Fix b",
    )

    graph = build_graph(tmp_path, findings=(finding,))
    step = next(item for item in graph.reading_order if item.file == "b.py")

    assert step.rank == 1
    assert step.score == 45
    assert "fix_now finding" in step.reasons
    node = next(item for item in graph.nodes if item.file == "b.py")
    assert node.finding_ids == ("finding-b",)
    assert node.max_severity is Severity.FIX_NOW
