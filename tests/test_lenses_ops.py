"""Tests for the operations production lens."""

from __future__ import annotations

from pathlib import Path

from vibecheck.config import load_config
from vibecheck.filesystem import FileIndex, SourceFile, build_file_index
from vibecheck.graph.builder import build_graph
from vibecheck.graph.models import (
    GraphNode,
    Layer,
    LensStatus,
    NodeKind,
    RepoGraph,
)
from vibecheck.ignore import load_ignore_matcher
from vibecheck.lenses.ops import evaluate
from vibecheck.lenses.registry import run_lenses
from vibecheck.models import Confidence, Severity

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "lenses" / "ops"


def _node(
    node_id: str,
    *,
    kind: NodeKind = NodeKind.SERVICE_MODULE,
    layer: Layer = Layer.LOGIC,
    file: str = "",
    line: int | None = None,
) -> GraphNode:
    return GraphNode(
        id=node_id,
        kind=kind,
        layer=layer,
        label=file or node_id,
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


def test_missing_lockfile_covers_javascript_ecosystem() -> None:
    files = _files("package.json", "{}")
    findings = evaluate(RepoGraph(), files=files)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.canonical_rule_id == "vibecheck.lens.ops.missing-lockfile"
    assert finding.severity is Severity.FIX_SOON
    assert finding.confidence is Confidence.HIGH
    assert finding.file == "package.json"
    assert finding.line == 1

    for lockfile in (
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lock",
        "bun.lockb",
    ):
        assert evaluate(
            RepoGraph(),
            files=_files("package.json", "{}", lockfile, ""),
        ) == ()


def test_missing_lockfile_covers_python_and_pinned_requirements() -> None:
    pyproject = _files("pyproject.toml", "[project]\nname = 'x'\n")
    findings = evaluate(RepoGraph(), files=pyproject)
    assert [finding.file for finding in findings] == ["pyproject.toml"]

    for lockfile in ("uv.lock", "poetry.lock", "Pipfile.lock"):
        assert evaluate(
            RepoGraph(),
            files=_files(
                "pyproject.toml",
                "[project]\nname = 'x'\n",
                lockfile,
                "",
            ),
        ) == ()

    assert evaluate(
        RepoGraph(),
        files=_files(
            "requirements.txt",
            "flask==3.0.0\nrequests==2.32.0\n",
        ),
    ) == ()

    unpinned = _files(
        "requirements.txt",
        "# generated\nflask>=3.0\nrequests\n",
    )
    findings = evaluate(RepoGraph(), files=unpinned)
    assert len(findings) == 1
    assert findings[0].file == "requirements.txt"


def test_missing_lockfile_reports_both_ecosystems_and_uses_graph_fallback() -> None:
    files = _files(
        "pyproject.toml",
        "[project]\nname = 'x'\n",
        "package.json",
        "{}",
    )
    findings = evaluate(RepoGraph(), files=files)

    assert [finding.file for finding in findings] == [
        "package.json",
        "pyproject.toml",
    ]

    graph = RepoGraph(
        nodes=(
            _node(
                "config:package.json",
                kind=NodeKind.INFRA_CONFIG,
                layer=Layer.INFRA,
                file="package.json",
            ),
        )
    )
    assert [finding.file for finding in evaluate(graph)] == ["package.json"]


def test_unstructured_server_logging_detects_python_and_javascript() -> None:
    python_graph = RepoGraph(
        nodes=(
            _node(
                "file:server/app.py",
                layer=Layer.API,
                file="server/app.py",
            ),
        )
    )
    python_files = _files(
        "server/app.py",
        "def handler(request):\n"
        "    print('user', request)\n"
        "    return None\n",
    )
    findings = evaluate(python_graph, files=python_files)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.canonical_rule_id == (
        "vibecheck.lens.ops.unstructured-server-logging"
    )
    assert finding.severity is Severity.FIX_SOON
    assert finding.confidence is Confidence.LOW
    assert finding.file == "server/app.py"
    assert finding.line == 2

    js_graph = RepoGraph(
        nodes=(
            _node(
                "file:server/routes.ts",
                layer=Layer.API,
                file="server/routes.ts",
            ),
        )
    )
    js_files = _files(
        "server/routes.ts",
        'console.log("request", id);\n',
    )
    js_findings = evaluate(js_graph, files=js_files)
    assert len(js_findings) == 1
    assert js_findings[0].line == 1


def test_unstructured_server_logging_skips_structured_client_and_comments() -> None:
    graph = RepoGraph(
        nodes=(
            _node(
                "file:server/app.py",
                layer=Layer.API,
                file="server/app.py",
            ),
            _node(
                "file:server/routes.ts",
                layer=Layer.API,
                file="server/routes.ts",
            ),
            _node(
                "file:src/client.ts",
                kind=NodeKind.UI_COMPONENT,
                layer=Layer.CLIENT,
                file="src/client.ts",
            ),
        )
    )
    files = _files(
        "server/app.py",
        "import json\n"
        "print(json.dumps({'event': 'request'}))\n"
        "# print('commented out')\n"
        "message = \"print('not a call')\"\n",
        "server/routes.ts",
        'console.log(JSON.stringify({ event: "request" }));\n'
        'const message = "console.log(nope)";\n'
        "// console.log(nope);\n",
        "src/client.ts",
        'console.log("client debug");\n',
    )

    assert evaluate(graph, files=files) == ()


def test_unstructured_server_logging_includes_route_files_and_caps() -> None:
    graph = RepoGraph(
        nodes=(
            _node("file:server/route.ts", file="server/route.ts"),
            _node(
                "route:server/route.ts:1:/api/items",
                kind=NodeKind.API_ROUTE,
                layer=Layer.API,
                file="server/route.ts",
                line=1,
            ),
        )
    )
    files = _files(
        "server/route.ts",
        'console.log("first");\nconsole.log("second");\n',
    )
    findings = evaluate(graph, files=files)
    assert len(findings) == 1
    assert findings[0].line == 1

    nodes = tuple(
        _node(
            f"file:server/app-{index}.py",
            layer=Layer.API,
            file=f"server/app-{index}.py",
        )
        for index in range(12)
    )
    many_files = _files(
        *(
            item
            for index in range(12)
            for item in (
                f"server/app-{index}.py",
                f"print('log {index}')\n",
            )
        )
    )
    assert len(evaluate(RepoGraph(nodes=nodes), files=many_files)) == 10


def test_missing_dockerignore_requires_dockerfile_and_respects_ignore_file() -> None:
    docker = _files("Dockerfile", "FROM python:3.12-slim\n")
    findings = evaluate(RepoGraph(), files=docker)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.canonical_rule_id == "vibecheck.lens.ops.missing-dockerignore"
    assert finding.severity is Severity.MINOR
    assert finding.confidence is Confidence.MEDIUM
    assert finding.file == "Dockerfile"
    assert finding.line == 1

    assert evaluate(
        RepoGraph(),
        files=_files(
            "Dockerfile",
            "FROM python:3.12-slim\n",
            ".dockerignore",
            ".git\nnode_modules\n",
        ),
    ) == ()
    assert evaluate(RepoGraph(), files=_files("src/app.py", "x = 1\n")) == ()
    assert any(
        item.canonical_rule_id == "vibecheck.lens.ops.missing-dockerignore"
        for item in evaluate(
            RepoGraph(),
            files=_files("Dockerfile.prod", "FROM python:3.12-slim\n"),
        )
    )

    graph = RepoGraph(
        nodes=(
            _node(
                "config:Dockerfile",
                kind=NodeKind.INFRA_CONFIG,
                layer=Layer.INFRA,
                file="Dockerfile",
            ),
        )
    )
    assert [finding.file for finding in evaluate(graph)] == ["Dockerfile"]


def test_ops_fixture_and_clean_scorecard() -> None:
    config = load_config(FIXTURE)
    matcher = load_ignore_matcher(FIXTURE, config)
    index = build_file_index(FIXTURE, config=config, matcher=matcher)
    graph = build_graph(index, config=config)
    findings = evaluate(graph, files=index)

    assert {finding.canonical_rule_id for finding in findings} == {
        "vibecheck.lens.ops.missing-lockfile",
        "vibecheck.lens.ops.unstructured-server-logging",
        "vibecheck.lens.ops.missing-dockerignore",
    }

    clean_index = _files(
        "package.json",
        "{}",
        "package-lock.json",
        "{}",
    )
    run = run_lenses(RepoGraph(), selected=("ops",), files=clean_index)
    assert run.findings == ()
    assert run.scorecards[0].status is LensStatus.PASS
    assert run.results[0].scorecard.score == 100

    no_snapshot = run_lenses(RepoGraph(), selected=("ops",))
    assert no_snapshot.scorecards[0].status is LensStatus.PASS
    assert "source snapshot unavailable" in no_snapshot.scorecards[0].rationale
