"""Tests for the reliability production lens."""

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
from vibecheck.lenses.reliability import evaluate
from vibecheck.models import Confidence, Severity

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "lenses" / "reliability"


def _node(
    node_id: str,
    *,
    kind: NodeKind = NodeKind.SERVICE_MODULE,
    layer: Layer = Layer.LOGIC,
    file: str = "",
    label: str = "",
    **kwargs,
) -> GraphNode:
    return GraphNode(
        id=node_id,
        kind=kind,
        layer=layer,
        label=label or file or node_id,
        file=file,
        **kwargs,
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


def test_missing_outbound_timeout_groups_by_file_and_service() -> None:
    graph = RepoGraph(
        nodes=(
            _node("file:worker.py", file="worker.py"),
            _node(
                "external:openai",
                kind=NodeKind.EXTERNAL_SERVICE,
                layer=Layer.EXTERNAL,
                label="openai",
            ),
        ),
        edges=(
            _edge(
                "file:worker.py",
                "external:openai",
                EdgeKind.CALLS_EXTERNAL,
                label="openai (chat.create; timeout=none)",
                file="worker.py",
                line=12,
            ),
            _edge(
                "file:worker.py",
                "external:openai",
                EdgeKind.CALLS_EXTERNAL,
                label="openai (responses.create; timeout=none)",
                file="worker.py",
                line=4,
            ),
        ),
    )

    findings = evaluate(graph)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.canonical_rule_id == (
        "vibecheck.lens.reliability.missing-outbound-timeout"
    )
    assert finding.rule == "missing-outbound-timeout"
    assert finding.severity is Severity.FIX_SOON
    assert finding.confidence is Confidence.LOW
    assert finding.file == "worker.py"
    assert finding.line == 4
    assert finding.symbol == "openai"


def test_missing_outbound_timeout_explicit_or_zero_timeout_is_ignored() -> None:
    graph = RepoGraph(
        nodes=(
            _node("file:worker.py", file="worker.py"),
            _node(
                "external:openai",
                kind=NodeKind.EXTERNAL_SERVICE,
                layer=Layer.EXTERNAL,
                label="openai",
            ),
        ),
        edges=(
            _edge(
                "file:worker.py",
                "external:openai",
                EdgeKind.CALLS_EXTERNAL,
                label="openai (chat.create; timeout=30)",
                file="worker.py",
                line=4,
            ),
            _edge(
                "file:worker.py",
                "external:openai",
                EdgeKind.CALLS_EXTERNAL,
                label="openai (responses.create; timeout=0)",
                file="worker.py",
                line=8,
            ),
        ),
    )

    assert evaluate(graph) == ()


def test_missing_outbound_timeout_is_sorted_and_capped() -> None:
    nodes = [_node("file:worker.py", file="worker.py")]
    edges = []
    for index in range(12):
        service = f"service-{index:02d}"
        nodes.append(
            _node(
                f"external:{service}",
                kind=NodeKind.EXTERNAL_SERVICE,
                layer=Layer.EXTERNAL,
                label=service,
            )
        )
        edges.append(
            _edge(
                "file:worker.py",
                f"external:{service}",
                EdgeKind.CALLS_EXTERNAL,
                label=f"{service} (call; timeout=none)",
                file="worker.py",
                line=20 - index,
            )
        )
    graph = RepoGraph(nodes=tuple(nodes), edges=tuple(edges))

    findings = evaluate(graph)

    assert len(findings) == 10
    assert [finding.line for finding in findings] == sorted(
        finding.line for finding in findings
    )


def test_error_boundary_uses_first_page_and_can_be_suppressed() -> None:
    config = load_config(FIXTURE)
    matcher = load_ignore_matcher(FIXTURE, config)
    index = build_file_index(FIXTURE, config=config, matcher=matcher)
    graph = build_graph(index, config=config)

    findings = evaluate(graph, files=index)

    assert [finding.canonical_rule_id for finding in findings] == [
        "vibecheck.lens.reliability.missing-error-boundary"
    ]
    finding = findings[0]
    assert finding.file == "pages/about.tsx"
    assert finding.line == 1
    assert finding.severity is Severity.FIX_SOON
    assert finding.confidence is Confidence.MEDIUM


def test_error_boundary_false_positives_are_avoided() -> None:
    pages = (
        _node(
            "file:pages/a.tsx",
            kind=NodeKind.UI_PAGE,
            layer=Layer.CLIENT,
            file="pages/a.tsx",
        ),
        _node(
            "file:pages/b.tsx",
            kind=NodeKind.UI_PAGE,
            layer=Layer.CLIENT,
            file="pages/b.tsx",
        ),
    )
    one_page = RepoGraph(nodes=pages[:1])
    assert evaluate(one_page, files=_files()) == ()

    app_error = _files(
        "pages/a.tsx",
        "export default function A() { return null; }",
        "pages/b.tsx",
        "export default function B() { return null; }",
        "app/dashboard/error.tsx",
        "export default function ErrorPage() { return null; }",
    )
    assert evaluate(RepoGraph(nodes=pages), files=app_error) == ()

    pages_error = _files(
        "pages/a.tsx",
        "export default function A() { return null; }",
        "pages/b.tsx",
        "export default function B() { return null; }",
        "pages/_error.tsx",
        "export default function ErrorPage() { return null; }",
    )
    assert evaluate(RepoGraph(nodes=pages), files=pages_error) == ()

    boundary_text = _files(
        "pages/a.tsx",
        "export default function A() { return null; }",
        "pages/b.tsx",
        "export const ErrorBoundary = () => null;",
    )
    assert evaluate(RepoGraph(nodes=pages), files=boundary_text) == ()

    unrelated_error_name = _files(
        "pages/a.tsx",
        "export default function A() { return null; }",
        "pages/b.tsx",
        "export default function B() { return null; }",
        "src/error.tsx",
        "export default function ErrorPage() { return null; }",
    )
    findings = evaluate(RepoGraph(nodes=pages), files=unrelated_error_name)
    assert {finding.canonical_rule_id for finding in findings} == {
        "vibecheck.lens.reliability.missing-error-boundary"
    }


def test_healthcheck_requires_routes_and_infrastructure_and_exact_path() -> None:
    route = _node(
        "route:app.py:4:/api/users",
        kind=NodeKind.API_ROUTE,
        layer=Layer.API,
        file="app.py",
        label="/api/users",
    )
    infra_second = _node(
        "config:fly.toml",
        kind=NodeKind.INFRA_CONFIG,
        layer=Layer.INFRA,
        file="fly.toml",
        label="fly.toml",
    )
    infra_first = _node(
        "config:Dockerfile",
        kind=NodeKind.INFRA_CONFIG,
        layer=Layer.INFRA,
        file="Dockerfile",
        label="Dockerfile",
    )
    graph = RepoGraph(nodes=(route, infra_second, infra_first))

    findings = evaluate(graph)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.canonical_rule_id == (
        "vibecheck.lens.reliability.missing-healthcheck"
    )
    assert finding.file == "Dockerfile"
    assert finding.line == 1
    assert finding.severity is Severity.MINOR
    assert finding.confidence is Confidence.LOW

    for healthy_path in ("/health", "/healthz", "/_health", "/ready", "/readiness", "/live", "/liveness"):
        healthy = RepoGraph(
            nodes=(
                route,
                _node(
                    "route:health.py:1:health",
                    kind=NodeKind.API_ROUTE,
                    layer=Layer.API,
                    file="health.py",
                    label=healthy_path,
                ),
                infra_first,
            )
        )
        assert evaluate(healthy) == ()

    for near_miss in ("/healthcare", "/api/health"):
        near_miss_graph = RepoGraph(
            nodes=(
                route,
                _node(
                    f"route:health.py:1:{near_miss}",
                    kind=NodeKind.API_ROUTE,
                    layer=Layer.API,
                    file="health.py",
                    label=near_miss,
                ),
                infra_first,
            )
        )
        assert {item.canonical_rule_id for item in evaluate(near_miss_graph)} == {
            "vibecheck.lens.reliability.missing-healthcheck"
        }

    assert evaluate(RepoGraph(nodes=(route,))) == ()
    assert evaluate(RepoGraph(nodes=(infra_first,))) == ()


def test_reliability_findings_have_expected_deterministic_order() -> None:
    graph = RepoGraph(
        nodes=(
            _node(
                "file:pages/b.tsx",
                kind=NodeKind.UI_PAGE,
                layer=Layer.CLIENT,
                file="pages/b.tsx",
            ),
            _node(
                "file:pages/a.tsx",
                kind=NodeKind.UI_PAGE,
                layer=Layer.CLIENT,
                file="pages/a.tsx",
            ),
            _node(
                "route:app.py:1:/api/x",
                kind=NodeKind.API_ROUTE,
                layer=Layer.API,
                file="app.py",
                label="/api/x",
            ),
            _node(
                "config:Dockerfile",
                kind=NodeKind.INFRA_CONFIG,
                layer=Layer.INFRA,
                file="Dockerfile",
            ),
            _node("file:worker.py", file="worker.py"),
            _node(
                "external:stripe",
                kind=NodeKind.EXTERNAL_SERVICE,
                layer=Layer.EXTERNAL,
                label="stripe",
            ),
        ),
        edges=(
            _edge(
                "file:worker.py",
                "external:stripe",
                EdgeKind.CALLS_EXTERNAL,
                label="stripe (charge; timeout=none)",
                file="worker.py",
                line=7,
            ),
        ),
    )

    findings = evaluate(graph)

    assert [
        (finding.file, finding.line, finding.canonical_rule_id)
        for finding in findings
    ] == sorted(
        (finding.file, finding.line, finding.canonical_rule_id)
        for finding in findings
    )
