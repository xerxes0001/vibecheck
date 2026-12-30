from __future__ import annotations

import json
from pathlib import Path

import pytest

from vibecheck.graph.models import GraphNode, Layer, NodeKind, RepoGraph, repo_graph_to_dict

SCHEMA_PATH = (
    Path(__file__).resolve().parents[1]
    / "src"
    / "vibecheck"
    / "schemas"
    / "repo-graph-2.1.schema.json"
)


def _schema() -> dict[str, object]:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def _validate_required_and_extra(
    value: object, schema: dict[str, object], defs: dict[str, object]
) -> None:
    if "$ref" in schema:
        name = str(schema["$ref"]).rsplit("/", 1)[-1]
        _validate_required_and_extra(value, defs[name], defs)  # type: ignore[arg-type]
        return
    schema_type = schema.get("type")
    if schema_type == "object":
        assert isinstance(value, dict), "expected object"
        if schema.get("additionalProperties") is False:
            allowed = set(schema.get("properties", {}))  # type: ignore[arg-type]
            extra = set(value) - allowed
            assert not extra, f"unexpected properties: {sorted(extra)}"
        for key in schema.get("required", []):  # type: ignore[union-attr]
            assert key in value, f"missing required property: {key}"
        for key, child in schema.get("properties", {}).items():  # type: ignore[union-attr]
            if key in value:
                _validate_required_and_extra(value[key], child, defs)
    elif schema_type == "array":
        assert isinstance(value, list), "expected array"
        for item in value:
            _validate_required_and_extra(item, schema["items"], defs)  # type: ignore[arg-type]
    elif schema_type == "integer":
        assert isinstance(value, int) and not isinstance(value, bool)
    elif schema_type == "string":
        assert isinstance(value, str)
    if "enum" in schema:
        assert value in schema["enum"]
    if "const" in schema:
        assert value == schema["const"]
    for option in schema.get("anyOf", []):  # type: ignore[union-attr]
        if option.get("type") == "null" and value is None:
            return
        if option.get("type") == "string" and isinstance(value, str):
            return
        if option.get("$ref"):
            name = str(option["$ref"]).rsplit("/", 1)[-1]
            if defs[name].get("type") == "object" and isinstance(value, dict):  # type: ignore[index]
                _validate_required_and_extra(value, defs[name], defs)  # type: ignore[arg-type]
                return
    if "anyOf" in schema:
        raise AssertionError(f"value did not match anyOf: {value!r}")


def test_schema_is_draft_2020_12_and_strict() -> None:
    schema = _schema()
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["$id"].endswith("repo-graph-2.1.schema.json")
    assert schema["properties"]["schema_version"]["const"] == "2.1"  # type: ignore[index]
    assert schema["additionalProperties"] is False


def test_every_object_definition_rejects_extra_properties() -> None:
    schema = _schema()
    objects = [schema, *schema.get("$defs", {}).values()]  # type: ignore[union-attr]

    map_property_sets = [
        set(schema["$defs"][name]["properties"])
        for name in ("layerCountMap", "kindCountMap", "confidenceCountMap")
    ]

    def walk(node: object) -> None:
        if isinstance(node, dict):
            if node.get("type") == "object":
                assert node.get("additionalProperties") is False
                if set(node.get("properties", ())) not in map_property_sets:
                    assert set(node.get("required", ())) == set(node.get("properties", ()))
            for child in node.values():
                walk(child)
        elif isinstance(node, list):
            for child in node:
                walk(child)

    for definition in objects:
        walk(definition)


def test_schema_accepts_serialized_graph_and_rejects_mutation() -> None:
    schema = _schema()
    defs = schema["$defs"]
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
            ),
        ),
    )
    payload = repo_graph_to_dict(graph)
    _validate_required_and_extra(payload, schema, defs)  # type: ignore[arg-type]

    with pytest.raises(AssertionError, match="unexpected properties"):
        _validate_required_and_extra({**payload, "extra": 1}, schema, defs)  # type: ignore[arg-type]  # type: ignore[dict-item]

    broken = dict(payload)
    broken.pop("target")
    with pytest.raises(AssertionError, match="missing required property"):
        _validate_required_and_extra(broken, schema, defs)  # type: ignore[arg-type]
