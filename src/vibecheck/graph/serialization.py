"""Strict JSON serialization for RepoGraph 2.1."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import fields
from enum import Enum
from types import MappingProxyType

from vibecheck.graph.model_types import (
    DEFAULT_FINDING_COUNTS,
    REPO_GRAPH_SCHEMA_VERSION,
    ClusterKind,
    ClusterSummary,
    DegreeHotspot,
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
)
from vibecheck.models import Confidence, JsonValue, Severity, model_to_dict


def repo_graph_to_dict(graph: RepoGraph) -> dict[str, JsonValue]:
    """Serialize *graph* with declaration-order keys and no omitted fields."""
    data = model_to_dict(graph)
    if not isinstance(data, dict):
        raise TypeError("RepoGraph must serialize to an object")
    return data


def repo_graph_to_json(graph: RepoGraph) -> str:
    """Serialize *graph* as compact deterministic JSON."""
    return json.dumps(
        repo_graph_to_dict(graph), separators=(",", ":"), ensure_ascii=False
    )


def _expect_object(value: object, label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise TypeError(f"{label} must be an object")
    return value


def _expect_strict_keys(
    data: Mapping[str, object], model_type: type[object], label: str
) -> None:
    expected = {item.name for item in fields(model_type)}
    actual = set(data)
    missing = sorted(expected - actual)
    if missing:
        raise ValueError(f"{label} is missing required fields: {', '.join(missing)}")
    unknown = sorted(actual - expected)
    if unknown:
        raise ValueError(f"{label} has unknown fields: {', '.join(unknown)}")


def _expect_str(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{label} must be a string")
    return value


def _expect_bool(value: object, label: str) -> bool:
    if not isinstance(value, bool):
        raise TypeError(f"{label} must be a boolean")
    return value


def _expect_int(value: object, label: str, *, minimum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{label} must be an integer")
    if minimum is not None and value < minimum:
        raise ValueError(f"{label} must be >= {minimum}")
    return value


def _optional_int(value: object, label: str, *, minimum: int | None = None) -> int | None:
    if value is None:
        return None
    return _expect_int(value, label, minimum=minimum)


def _expect_list(value: object, label: str) -> list[object]:
    if not isinstance(value, list):
        raise TypeError(f"{label} must be an array")
    return value


def _expect_str_tuple(value: object, label: str) -> tuple[str, ...]:
    return tuple(_expect_str(item, f"{label}[{index}]") for index, item in enumerate(_expect_list(value, label)))


def _expect_int_mapping(value: object, label: str) -> Mapping[str, int]:
    data = _expect_object(value, label)
    result: dict[str, int] = {}
    for key, item in data.items():
        if not isinstance(key, str):
            raise TypeError(f"{label} keys must be strings")
        result[key] = _expect_int(item, f"{label}.{key}", minimum=0)
    return MappingProxyType(result)


def _expect_finding_counts(value: object, label: str) -> Mapping[str, int]:
    data = _expect_object(value, label)
    expected = set(DEFAULT_FINDING_COUNTS)
    if set(data) != expected:
        missing = sorted(expected - set(data))
        unknown = sorted(set(data) - expected)
        if missing:
            raise ValueError(f"{label} is missing required fields: {', '.join(missing)}")
        raise ValueError(f"{label} has unknown fields: {', '.join(unknown)}")
    return MappingProxyType(
        {
            key: _expect_int(data[key], f"{label}.{key}", minimum=0)
            for key in DEFAULT_FINDING_COUNTS
        }
    )


def _expect_enum(value: object, enum_type: type[Enum], label: str) -> object:
    if not isinstance(value, str):
        raise TypeError(f"{label} must be a string enum value")
    try:
        return enum_type(value)
    except ValueError as exc:
        raise ValueError(f"{label} has invalid value: {value!r}") from exc


def _optional_severity(value: object, label: str) -> Severity | None:
    if value is None:
        return None
    if not isinstance(value, str) or value not in {item.value for item in Severity}:
        raise ValueError(f"{label} has invalid severity: {value!r}")
    return Severity(value)


def _node_from_dict(value: object, label: str) -> GraphNode:
    data = _expect_object(value, label)
    _expect_strict_keys(data, GraphNode, label)
    return GraphNode(
        id=_expect_str(data["id"], f"{label}.id"),
        kind=_expect_enum(data["kind"], NodeKind, f"{label}.kind"),  # type: ignore[arg-type]
        layer=_expect_enum(data["layer"], Layer, f"{label}.layer"),  # type: ignore[arg-type]
        label=_expect_str(data["label"], f"{label}.label"),
        file=_expect_str(data["file"], f"{label}.file"),
        line=_optional_int(data["line"], f"{label}.line", minimum=1),
        cluster=_expect_str(data["cluster"], f"{label}.cluster"),
        role_summary=_expect_str(data["role_summary"], f"{label}.role_summary"),
        exports=_expect_str_tuple(data["exports"], f"{label}.exports"),
        env_reads=_expect_str_tuple(data["env_reads"], f"{label}.env_reads"),
        finding_ids=_expect_str_tuple(data["finding_ids"], f"{label}.finding_ids"),
        max_severity=_optional_severity(data["max_severity"], f"{label}.max_severity"),
        finding_counts=_expect_finding_counts(
            data["finding_counts"], f"{label}.finding_counts"
        ),
    )


def _edge_from_dict(value: object, label: str) -> GraphEdge:
    data = _expect_object(value, label)
    _expect_strict_keys(data, GraphEdge, label)
    kind = _expect_enum(data["kind"], EdgeKind, f"{label}.kind")
    confidence = _expect_enum(data["confidence"], Confidence, f"{label}.confidence")
    return GraphEdge(
        id=_expect_str(data["id"], f"{label}.id"),
        source=_expect_str(data["source"], f"{label}.source"),
        target=_expect_str(data["target"], f"{label}.target"),
        kind=kind,  # type: ignore[arg-type]
        confidence=confidence,  # type: ignore[arg-type]
        label=_expect_str(data["label"], f"{label}.label"),
        file=_expect_str(data["file"], f"{label}.file"),
        line=_optional_int(data["line"], f"{label}.line", minimum=1),
    )


def _flow_from_dict(value: object, label: str) -> RequestFlow:
    data = _expect_object(value, label)
    _expect_strict_keys(data, RequestFlow, label)
    return RequestFlow(
        id=_expect_str(data["id"], f"{label}.id"),
        entry=_expect_str(data["entry"], f"{label}.entry"),
        exit=_expect_str(data["exit"], f"{label}.exit"),
        steps=_expect_str_tuple(data["steps"], f"{label}.steps"),
        method=_expect_str(data["method"], f"{label}.method"),
        path=_expect_str(data["path"], f"{label}.path"),
        guarded=_expect_bool(data["guarded"], f"{label}.guarded"),
        risk=_optional_severity(data["risk"], f"{label}.risk"),
        risk_reason=_expect_str(data["risk_reason"], f"{label}.risk_reason"),
        finding_ids=_expect_str_tuple(data["finding_ids"], f"{label}.finding_ids"),
        env_reads=_expect_str_tuple(data["env_reads"], f"{label}.env_reads"),
        external_services=_expect_str_tuple(
            data["external_services"], f"{label}.external_services"
        ),
        db_tables=_expect_str_tuple(data["db_tables"], f"{label}.db_tables"),
    )


def _reading_step_from_dict(value: object, label: str) -> ReadingStep:
    data = _expect_object(value, label)
    _expect_strict_keys(data, ReadingStep, label)
    return ReadingStep(
        rank=_expect_int(data["rank"], f"{label}.rank", minimum=1),
        node_id=_expect_str(data["node_id"], f"{label}.node_id"),
        file=_expect_str(data["file"], f"{label}.file"),
        symbol=_expect_str(data["symbol"], f"{label}.symbol"),
        title=_expect_str(data["title"], f"{label}.title"),
        score=_expect_int(data["score"], f"{label}.score"),
        reasons=_expect_str_tuple(data["reasons"], f"{label}.reasons"),
        depends_on=_expect_str_tuple(data["depends_on"], f"{label}.depends_on"),
    )


def _cluster_from_dict(value: object, label: str) -> ClusterSummary:
    data = _expect_object(value, label)
    _expect_strict_keys(data, ClusterSummary, label)
    kind = _expect_enum(data["kind"], ClusterKind, f"{label}.kind")
    return ClusterSummary(
        id=_expect_str(data["id"], f"{label}.id"),
        label=_expect_str(data["label"], f"{label}.label"),
        kind=kind,  # type: ignore[arg-type]
        root=_expect_str(data["root"], f"{label}.root"),
        node_count=_expect_int(data["node_count"], f"{label}.node_count", minimum=0),
        file_count=_expect_int(data["file_count"], f"{label}.file_count", minimum=0),
        internal_edge_count=_expect_int(
            data["internal_edge_count"], f"{label}.internal_edge_count", minimum=0
        ),
        cross_edge_count=_expect_int(
            data["cross_edge_count"], f"{label}.cross_edge_count", minimum=0
        ),
        finding_counts=_expect_finding_counts(
            data["finding_counts"], f"{label}.finding_counts"
        ),
        max_severity=_optional_severity(data["max_severity"], f"{label}.max_severity"),
        members=_expect_str_tuple(data["members"], f"{label}.members"),
        representative=_expect_str(
            data["representative"], f"{label}.representative"
        ),
    )


def _hotspot_from_dict(value: object, label: str) -> DegreeHotspot:
    data = _expect_object(value, label)
    _expect_strict_keys(data, DegreeHotspot, label)
    layer = _expect_enum(data["layer"], Layer, f"{label}.layer")
    return DegreeHotspot(
        node_id=_expect_str(data["node_id"], f"{label}.node_id"),
        label=_expect_str(data["label"], f"{label}.label"),
        layer=layer,  # type: ignore[arg-type]
        degree=_expect_int(data["degree"], f"{label}.degree", minimum=0),
    )


def _metrics_from_dict(value: object, label: str) -> GraphMetrics:
    data = _expect_object(value, label)
    _expect_strict_keys(data, GraphMetrics, label)
    raw_cycles = _expect_list(data["cycles"], f"{label}.cycles")
    cycles = tuple(_expect_str_tuple(item, f"{label}.cycles[{index}]") for index, item in enumerate(raw_cycles))
    hotspots_in = _expect_list(data["fan_in_hotspots"], f"{label}.fan_in_hotspots")
    hotspots_out = _expect_list(data["fan_out_hotspots"], f"{label}.fan_out_hotspots")
    return GraphMetrics(
        node_count=_expect_int(data["node_count"], f"{label}.node_count", minimum=0),
        edge_count=_expect_int(data["edge_count"], f"{label}.edge_count", minimum=0),
        layer_counts=_expect_int_mapping(data["layer_counts"], f"{label}.layer_counts"),
        kind_counts=_expect_int_mapping(data["kind_counts"], f"{label}.kind_counts"),
        confidence_counts=_expect_int_mapping(data["confidence_counts"], f"{label}.confidence_counts"),
        cycle_count=_expect_int(data["cycle_count"], f"{label}.cycle_count", minimum=0),
        cycles=cycles,
        orphan_node_ids=_expect_str_tuple(data["orphan_node_ids"], f"{label}.orphan_node_ids"),
        fan_in_hotspots=tuple(_hotspot_from_dict(item, f"{label}.fan_in_hotspots[{index}]") for index, item in enumerate(hotspots_in)),
        fan_out_hotspots=tuple(_hotspot_from_dict(item, f"{label}.fan_out_hotspots[{index}]") for index, item in enumerate(hotspots_out)),
        max_fan_in=_expect_int(data["max_fan_in"], f"{label}.max_fan_in", minimum=0),
        max_fan_out=_expect_int(data["max_fan_out"], f"{label}.max_fan_out", minimum=0),
        flow_count=_expect_int(data["flow_count"], f"{label}.flow_count", minimum=0),
        cluster_count=_expect_int(data["cluster_count"], f"{label}.cluster_count", minimum=0),
        file_count=_expect_int(data["file_count"], f"{label}.file_count", minimum=0),
        unresolved_import_count=_expect_int(data["unresolved_import_count"], f"{label}.unresolved_import_count", minimum=0),
        unresolved_api_call_count=_expect_int(data["unresolved_api_call_count"], f"{label}.unresolved_api_call_count", minimum=0),
        incomplete=_expect_bool(data["incomplete"], f"{label}.incomplete"),
        warnings=_expect_str_tuple(data["warnings"], f"{label}.warnings"),
    )


def _scorecard_from_dict(value: object, label: str) -> LensScorecard:
    data = _expect_object(value, label)
    _expect_strict_keys(data, LensScorecard, label)
    status = _expect_enum(data["status"], LensStatus, f"{label}.status")
    return LensScorecard(
        lens=_expect_str(data["lens"], f"{label}.lens"),
        title=_expect_str(data["title"], f"{label}.title"),
        status=status,  # type: ignore[arg-type]
        score=_expect_int(data["score"], f"{label}.score", minimum=0),
        finding_count=_expect_int(
            data["finding_count"], f"{label}.finding_count", minimum=0
        ),
        fix_now=_expect_int(data["fix_now"], f"{label}.fix_now", minimum=0),
        fix_soon=_expect_int(data["fix_soon"], f"{label}.fix_soon", minimum=0),
        minor=_expect_int(data["minor"], f"{label}.minor", minimum=0),
        rationale=_expect_str(data["rationale"], f"{label}.rationale"),
        top_rules=_expect_str_tuple(data["top_rules"], f"{label}.top_rules"),
    )


def _repo_graph_from_dict_impl(data: Mapping[str, JsonValue]) -> RepoGraph:
    mapping = _expect_object(data, "graph")
    _expect_strict_keys(mapping, RepoGraph, "graph")
    schema_version = _expect_str(mapping["schema_version"], "schema_version")
    if schema_version != REPO_GRAPH_SCHEMA_VERSION:
        raise ValueError(f"unsupported repo graph schema_version: {schema_version!r}")
    nodes_raw = _expect_list(mapping["nodes"], "nodes")
    edges_raw = _expect_list(mapping["edges"], "edges")
    flows_raw = _expect_list(mapping["flows"], "flows")
    reading_raw = _expect_list(mapping["reading_order"], "reading_order")
    clusters_raw = _expect_list(mapping["clusters"], "clusters")
    scorecards_raw = _expect_list(mapping["lens_scorecards"], "lens_scorecards")
    return RepoGraph(
        schema_version=schema_version,
        generated_at=_expect_str(mapping["generated_at"], "generated_at"),
        target=_expect_str(mapping["target"], "target"),
        nodes=tuple(_node_from_dict(item, f"nodes[{index}]") for index, item in enumerate(nodes_raw)),
        edges=tuple(_edge_from_dict(item, f"edges[{index}]") for index, item in enumerate(edges_raw)),
        flows=tuple(_flow_from_dict(item, f"flows[{index}]") for index, item in enumerate(flows_raw)),
        reading_order=tuple(_reading_step_from_dict(item, f"reading_order[{index}]") for index, item in enumerate(reading_raw)),
        clusters=tuple(_cluster_from_dict(item, f"clusters[{index}]") for index, item in enumerate(clusters_raw)),
        metrics=_metrics_from_dict(mapping["metrics"], "metrics"),
        lens_scorecards=tuple(_scorecard_from_dict(item, f"lens_scorecards[{index}]") for index, item in enumerate(scorecards_raw)),
        incomplete=_expect_bool(mapping["incomplete"], "incomplete"),
    )


def repo_graph_from_dict(data: Mapping[str, JsonValue]) -> RepoGraph:
    """Deserialize a strict schema 2.1 RepoGraph or raise ``ValueError``."""
    try:
        return _repo_graph_from_dict_impl(data)
    except TypeError as exc:
        raise ValueError(str(exc)) from exc
