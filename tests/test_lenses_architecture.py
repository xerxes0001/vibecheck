"""Tests for the architecture production lens."""

from __future__ import annotations

from pathlib import Path

from vibecheck.config import load_config
from vibecheck.filesystem import FileIndex, SourceFile, build_file_index
from vibecheck.graph.analytics import compute_analytics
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
from vibecheck.lenses.architecture import evaluate
from vibecheck.models import Confidence, Severity

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "lenses" / "architecture"
CLEAN_SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "clean_react_vite_ts"


def _node(
    node_id: str,
    *,
    kind: NodeKind = NodeKind.SERVICE_MODULE,
    layer: Layer = Layer.LOGIC,
    file: str = "",
    exports: tuple[str, ...] = (),
    line: int | None = None,
) -> GraphNode:
    return GraphNode(
        id=node_id,
        kind=kind,
        layer=layer,
        label=file or node_id,
        file=file,
        line=line,
        exports=exports,
    )


def _edge(
    source: str,
    target: str,
    *,
    line: int | None = 1,
) -> GraphEdge:
    return GraphEdge(
        id=build_edge_id(source, EdgeKind.IMPORTS, target),
        source=source,
        target=target,
        kind=EdgeKind.IMPORTS,
        confidence=Confidence.HIGH,
        file=source.removeprefix("file:"),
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


def test_circular_dependency_is_reported_once_per_cycle() -> None:
    graph = compute_analytics(
        RepoGraph(
            nodes=(
                _node("file:a.py", file="a.py"),
                _node("file:b.py", file="b.py"),
                _node("file:c.py", file="c.py"),
            ),
            edges=(
                _edge("file:a.py", "file:b.py", line=3),
                _edge("file:b.py", "file:a.py", line=7),
                _edge("file:c.py", "file:c.py", line=1),
            ),
        )
    )

    findings = evaluate(graph)

    circular = [
        finding
        for finding in findings
        if finding.canonical_rule_id
        == "vibecheck.lens.architecture.circular-dependency"
    ]
    assert len(circular) == 1
    finding = circular[0]
    assert finding.severity is Severity.FIX_SOON
    assert finding.confidence is Confidence.HIGH
    assert finding.file == "a.py"
    assert finding.line == 3

    self_loop = compute_analytics(
        RepoGraph(
            nodes=(_node("file:a.py", file="a.py"),),
            edges=(_edge("file:a.py", "file:a.py"),),
        )
    )
    assert evaluate(self_loop) == ()


def test_circular_dependency_caps_at_five_and_sorts() -> None:
    nodes: list[GraphNode] = []
    edges: list[GraphEdge] = []
    for index in range(6):
        first = f"file:{index}-a.py"
        second = f"file:{index}-b.py"
        nodes.extend(
            (
                _node(first, file=f"{index}-a.py"),
                _node(second, file=f"{index}-b.py"),
            )
        )
        edges.extend(
            (
                _edge(first, second, line=2),
                _edge(second, first, line=1),
            )
        )
    graph = compute_analytics(RepoGraph(nodes=tuple(nodes), edges=tuple(edges)))

    findings = [
        finding
        for finding in evaluate(graph)
        if finding.canonical_rule_id
        == "vibecheck.lens.architecture.circular-dependency"
    ]

    assert len(findings) == 5
    assert [finding.file for finding in findings] == sorted(
        finding.file for finding in findings
    )


def test_god_module_thresholds_cover_lines_exports_and_degree() -> None:
    large_file = "line\n" * 400
    graph = RepoGraph(nodes=(_node("file:big.py", file="big.py"),))
    findings = evaluate(graph, files=_files("big.py", large_file))
    god = next(
        finding
        for finding in findings
        if finding.canonical_rule_id
        == "vibecheck.lens.architecture.god-module"
    )
    assert god.severity is Severity.MINOR
    assert god.confidence is Confidence.MEDIUM
    assert god.file == "big.py"
    assert god.line == 1

    assert evaluate(
        graph, files=_files("big.py", "line\n" * 399)
    ) == ()

    exports = tuple(f"value_{index}" for index in range(25))
    exports_graph = RepoGraph(
        nodes=(_node("file:exports.py", file="exports.py", exports=exports),)
    )
    assert any(
        finding.canonical_rule_id
        == "vibecheck.lens.architecture.god-module"
        for finding in evaluate(exports_graph)
    )
    assert evaluate(
        RepoGraph(
            nodes=(
                _node(
                    "file:exports.py",
                    file="exports.py",
                    exports=exports[:24],
                ),
            )
        )
    ) == ()

    target_nodes = tuple(
        _node(f"file:t{index}.py", file=f"t{index}.py") for index in range(25)
    )
    highly_connected = RepoGraph(
        nodes=(_node("file:hub.py", file="hub.py"), *target_nodes),
        edges=tuple(
            _edge("file:hub.py", f"file:t{index}.py")
            for index in range(25)
        ),
    )
    assert any(
        finding.canonical_rule_id
        == "vibecheck.lens.architecture.god-module"
        for finding in evaluate(highly_connected)
    )

    medium = RepoGraph(
        nodes=(
            _node("file:medium.py", file="medium.py"),
            *tuple(
                _node(f"file:m{index}.py", file=f"m{index}.py")
                for index in range(20)
            ),
        ),
        edges=tuple(
            _edge("file:medium.py", f"file:m{index}.py")
            for index in range(20)
        ),
    )
    assert evaluate(medium, files=_files("medium.py", "line\n" * 200))
    assert evaluate(medium, files=_files("medium.py", "line\n" * 199)) == ()


def test_god_module_caps_at_ten_modules() -> None:
    nodes = tuple(
        _node(
            f"file:big-{index}.py",
            file=f"big-{index}.py",
            exports=tuple(f"e{item}" for item in range(25)),
        )
        for index in range(12)
    )

    findings = evaluate(RepoGraph(nodes=nodes))

    assert len(findings) == 10


def test_orphan_module_uses_metrics_exclusions_and_caps() -> None:
    graph = compute_analytics(
        RepoGraph(
            nodes=(
                _node("file:src/unused.py", file="src/unused.py", line=4),
                _node(
                    "file:pages/_app.tsx",
                    kind=NodeKind.UI_PAGE,
                    layer=Layer.CLIENT,
                    file="pages/_app.tsx",
                ),
                _node(
                    "file:app/page.tsx",
                    kind=NodeKind.UI_PAGE,
                    layer=Layer.CLIENT,
                    file="app/page.tsx",
                ),
                _node("file:__init__.py", file="__init__.py"),
                _node("file:tests/test_x.py", file="tests/test_x.py"),
                _node("file:src/vite-env.d.ts", file="src/vite-env.d.ts"),
            )
        )
    )

    findings = [
        finding
        for finding in evaluate(graph)
        if finding.canonical_rule_id
        == "vibecheck.lens.architecture.orphan-module"
    ]

    assert len(findings) == 1
    assert findings[0].file == "src/unused.py"
    assert findings[0].line == 4
    assert findings[0].severity is Severity.MINOR
    assert findings[0].confidence is Confidence.MEDIUM

    many = RepoGraph(
        nodes=tuple(
            _node(f"file:orphan-{index}.py", file=f"orphan-{index}.py", line=index + 1)
            for index in range(12)
        )
    )
    many = compute_analytics(many)
    orphan_findings = [
        finding
        for finding in evaluate(many)
        if finding.canonical_rule_id
        == "vibecheck.lens.architecture.orphan-module"
    ]
    assert len(orphan_findings) == 10


def test_architecture_fixture_and_clean_sample() -> None:
    config = load_config(FIXTURE)
    matcher = load_ignore_matcher(FIXTURE, config)
    index = build_file_index(FIXTURE, config=config, matcher=matcher)
    graph = build_graph(index, config=config)
    findings = evaluate(graph, files=index)

    assert {
        finding.canonical_rule_id for finding in findings
    } == {
        "vibecheck.lens.architecture.circular-dependency",
        "vibecheck.lens.architecture.orphan-module",
    }

    clean_config = load_config(CLEAN_SAMPLE)
    clean_matcher = load_ignore_matcher(CLEAN_SAMPLE, clean_config)
    clean_index = build_file_index(
        CLEAN_SAMPLE, config=clean_config, matcher=clean_matcher
    )
    clean_graph = build_graph(clean_index, config=clean_config)
    clean_findings = evaluate(clean_graph, files=clean_index)
    assert not any(
        finding.canonical_rule_id
        == "vibecheck.lens.architecture.orphan-module"
        for finding in clean_findings
    )
