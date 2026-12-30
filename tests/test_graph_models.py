from __future__ import annotations

import json
from dataclasses import fields

import pytest

from vibecheck.graph.models import (
    ClusterKind,
    ClusterSummary,
    EdgeKind,
    GraphEdge,
    GraphMetrics,
    GraphNode,
    Layer,
    LensScorecard,
    LensStatus,
    NodeKind,
    ReadingStep,
    RepoGraph,
    RequestFlow,
    TraceNeighbor,
    TraceResult,
    repo_graph_from_dict,
    repo_graph_to_dict,
    repo_graph_to_json,
)
from vibecheck.models import Confidence, Severity


def _minimal_graph() -> RepoGraph:
    return RepoGraph(
        generated_at="2026-12-27T00:00:00Z",
        target=".",
        nodes=(
            GraphNode(
                id="file:app.py",
                kind=NodeKind.SERVICE_MODULE,
                layer=Layer.LOGIC,
                label="app.py",
                file="app.py",
            ),
        ),
    )


def test_enum_values_match_contract() -> None:
    assert [item.value for item in NodeKind] == [
        "entrypoint",
        "ui_page",
        "ui_component",
        "api_route",
        "service_module",
        "data_model",
        "external_service",
        "env_var",
        "infra_config",
    ]
    assert [item.value for item in Layer] == [
        "client",
        "api",
        "logic",
        "data",
        "external",
        "infra",
    ]
    assert [item.value for item in EdgeKind] == [
        "imports",
        "calls_api",
        "handles_route",
        "queries_table",
        "calls_external",
        "reads_env",
        "guarded_by_auth",
        "configured_by",
    ]
    assert [item.value for item in ClusterKind] == ["directory", "layer", "other"]
    assert [item.value for item in LensStatus] == ["pass", "warn", "needs_work"]


def test_defaults_are_immutable_and_serializable() -> None:
    graph = _minimal_graph()
    node = graph.nodes[0]
    assert graph.schema_version == "2.1"
    assert graph.lens_scorecards == ()
    assert graph.incomplete is False
    assert dict(node.finding_counts) == {"fix_now": 0, "fix_soon": 0, "minor": 0}
    assert node.max_severity is None

    with pytest.raises(TypeError):
        node.finding_counts["fix_now"] = 1  # type: ignore[index]


def test_round_trip_preserves_every_model() -> None:
    graph = RepoGraph(
        generated_at="2026-12-27T00:00:00Z",
        target=".",
        nodes=(
            GraphNode(
                id="file:app.py",
                kind=NodeKind.SERVICE_MODULE,
                layer=Layer.LOGIC,
                label="app.py",
                file="app.py",
                line=4,
                cluster="cluster:root",
                role_summary="Application module",
                exports=("handler",),
                env_reads=("OPENAI_API_KEY",),
                finding_ids=("vc_123",),
                max_severity=Severity.FIX_NOW,
                finding_counts={"fix_now": 1, "fix_soon": 0, "minor": 0},
            ),
        ),
        edges=(
            GraphEdge(
                id="e:file:app.py|reads_env|env:OPENAI_API_KEY",
                source="file:app.py",
                target="env:OPENAI_API_KEY",
                kind=EdgeKind.READS_ENV,
                confidence=Confidence.HIGH,
                label="OPENAI_API_KEY",
                file="app.py",
                line=4,
            ),
        ),
        flows=(
            RequestFlow(
                id="flow:abc",
                entry="file:app.py",
                exit="env:OPENAI_API_KEY",
                steps=("file:app.py", "env:OPENAI_API_KEY"),
                method="GET",
                path="/thing",
                guarded=True,
                risk=Severity.FIX_NOW,
                risk_reason="fix_now finding in app.py",
                finding_ids=("vc_123",),
                env_reads=("OPENAI_API_KEY",),
            ),
        ),
        reading_order=(
            ReadingStep(
                rank=1,
                node_id="file:app.py",
                file="app.py",
                symbol="handler",
                title="app.py",
                score=50,
                reasons=("entrypoint",),
                depends_on=("file:lib.py",),
            ),
        ),
        clusters=(
            ClusterSummary(
                id="cluster:root",
                label="(root)",
                root=".",
                node_count=1,
                file_count=1,
                max_severity=Severity.FIX_NOW,
                members=("file:app.py",),
                representative="file:app.py",
            ),
        ),
        metrics=GraphMetrics(
            node_count=1,
            edge_count=1,
            layer_counts={"logic": 1},
            kind_counts={"service_module": 1},
            confidence_counts={"high": 1},
            cycle_count=1,
            cycles=(("file:a.py", "file:b.py"),),
            orphan_node_ids=("file:a.py",),
            flow_count=1,
            cluster_count=1,
            file_count=1,
            incomplete=True,
            warnings=("bounded",),
        ),
        lens_scorecards=(
            LensScorecard(
                lens="ops",
                title="Ops",
                status=LensStatus.WARN,
                score=90,
                finding_count=1,
                fix_soon=1,
                rationale="1 finding(s): 0 fix_now, 1 fix_soon, 0 minor.",
                top_rules=("vibecheck.lens.ops.missing-lockfile",),
            ),
        ),
        incomplete=True,
    )

    encoded = repo_graph_to_json(graph)
    decoded = json.loads(encoded)

    assert repo_graph_from_dict(decoded) == graph
    assert decoded["schema_version"] == "2.1"
    assert encoded == json.dumps(
        repo_graph_to_dict(graph), separators=(",", ":"), ensure_ascii=False
    )


def test_json_key_order_matches_dataclass_declaration() -> None:
    graph = _minimal_graph()
    data = repo_graph_to_dict(graph)
    assert list(data) == [item.name for item in fields(RepoGraph)]
    assert list(data["nodes"][0]) == [item.name for item in fields(GraphNode)]


def test_strict_deserializer_rejects_bad_input() -> None:
    valid = repo_graph_to_dict(_minimal_graph())

    with pytest.raises(ValueError, match="schema_version"):
        repo_graph_from_dict({**valid, "schema_version": "2.0"})
    with pytest.raises(ValueError, match="unknown"):
        repo_graph_from_dict({**valid, "extra": 1})
    missing = dict(valid)
    missing.pop("nodes")
    with pytest.raises(ValueError, match="missing"):
        repo_graph_from_dict(missing)
    with pytest.raises(ValueError, match="nodes"):
        repo_graph_from_dict({**valid, "nodes": "not-a-list"})
    with pytest.raises(ValueError, match="kind"):
        repo_graph_from_dict(
            {
                **valid,
                "nodes": [
                    {
                        **valid["nodes"][0],
                        "kind": "not-a-kind",
                    }
                ],
            }
        )


def test_trace_models_round_trip_as_part_of_serialization() -> None:
    trace = TraceResult(
        query="app.py",
        node=_minimal_graph().nodes[0],
        match_count=1,
        upstream=(TraceNeighbor(node_id="file:lib.py", depth=1, via_kind="imports"),),
        edge_ids=("e:1",),
        env=("API_KEY",),
        external_services=("openai",),
        db_tables=("users",),
        truncated=True,
    )
    data = repo_graph_to_dict(trace)
    assert data["node"]["id"] == "file:app.py"  # type: ignore[index]
    assert data["upstream"][0]["via_kind"] == "imports"  # type: ignore[index]
