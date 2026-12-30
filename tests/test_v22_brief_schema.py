from __future__ import annotations

import json
from pathlib import Path

from vibecheck.brief.models import (
    AIBriefStatus,
    BriefMode,
    BriefReport,
    EngineeringPosture,
    FlowWalkthrough,
    ReadingTourStep,
    StudyQuestion,
    SystemOverview,
    brief_to_dict,
)
from vibecheck.models import AIState

SCHEMA_PATH = (
    Path(__file__).resolve().parents[1]
    / "src"
    / "vibecheck"
    / "schemas"
    / "brief-2.2.schema.json"
)


def _schema() -> dict[str, object]:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def test_schema_is_draft_2020_12_and_strict() -> None:
    schema = _schema()

    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert str(schema["$id"]).endswith("brief-2.2.schema.json")
    assert schema["additionalProperties"] is False
    assert schema["properties"]["schema_version"]["const"] == "2.2"  # type: ignore[index]


def test_every_object_definition_rejects_extra_properties() -> None:
    schema = _schema()
    definitions = schema["$defs"]

    assert isinstance(definitions, dict)
    assert schema["required"] == list(schema["properties"])
    for name, definition in definitions.items():
        if definition.get("type") != "object":
            continue
        assert definition.get("additionalProperties") is False, name
        if name != "aiSections":
            assert set(definition.get("required", ())) == set(
                definition.get("properties", ())
            ), name


def test_schema_bounds_enums_and_timestamp_contract() -> None:
    schema = _schema()
    properties = schema["properties"]
    definitions = schema["$defs"]

    timestamp_options = properties["generated_at"]["anyOf"]
    assert timestamp_options == [
        {"type": "string", "const": ""},
        {
            "type": "string",
            "pattern": r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$",
        },
    ]
    assert properties["flows"]["maxItems"] == 8
    assert properties["reading_tour"]["maxItems"] == 8
    assert properties["questions"]["maxItems"] == 30
    assert properties["excluded_symbols"]["maxItems"] == 50
    assert properties["excluded_routes"]["maxItems"] == 50
    assert properties["warnings"]["maxItems"] == 25
    assert properties["mermaid"]["maxLength"] == 40000

    ai_sections = definitions["aiSections"]
    assert set(ai_sections["properties"]) == {"overview", "interview", "review"}
    assert ai_sections["additionalProperties"] is False
    assert all(
        item["type"] == "string" and item["maxLength"] == 4000
        for item in ai_sections["properties"].values()
    )

    assert definitions["engineeringPosture"]["properties"]["lens_scorecards"][
        "maxItems"
    ] == 4
    assert definitions["studyQuestion"]["properties"]["id"]["minLength"] == 1
    assert definitions["mode"]["enum"] == ["overview", "interview", "review"]
    assert definitions["studyTopic"]["enum"] == [
        "architecture",
        "data_flow",
        "security",
        "failure_modes",
        "tradeoffs",
        "operations",
    ]
    assert definitions["studyDifficulty"]["enum"] == [
        "core",
        "deep_dive",
        "curveball",
    ]
    assert definitions["questionSource"]["enum"] == ["deterministic", "ai"]


def test_schema_accepts_serialized_brief_and_rejects_mutation() -> None:
    schema = _schema()
    report = BriefReport(
        generated_at="2026-12-27T00:00:00Z",
        target="messy-app",
        mode=BriefMode.REVIEW,
        ai_status=AIBriefStatus(state=AIState.DISABLED),
        overview=SystemOverview(stack=("Python",)),
        flows=(
            FlowWalkthrough(
                id="flow:1",
                title="GET /health",
                steps=("The route returns health.",),
            ),
        ),
        reading_tour=(
            ReadingTourStep(
                step=1,
                file="app.py",
                check_understanding_prompt="Why is this route safe?",
            ),
        ),
        posture=EngineeringPosture(),
        questions=(
            StudyQuestion(
                id="q:det:security:12345678",
                question="How is authentication enforced?",
            ),
        ),
    )
    payload = brief_to_dict(report)
    assert _matches_schema(payload, schema, schema["$defs"])
    assert not _matches_schema({**payload, "extra": 1}, schema, schema["$defs"])


def _matches_schema(
    value: object,
    schema: dict[str, object],
    defs: dict[str, object],
) -> bool:
    if "$ref" in schema:
        name = str(schema["$ref"]).rsplit("/", 1)[-1]
        return _matches_schema(value, defs[name], defs)  # type: ignore[arg-type]
    if "anyOf" in schema:
        return any(
            _matches_schema(value, option, defs)
            for option in schema["anyOf"]  # type: ignore[union-attr]
        )
    schema_type = schema.get("type")
    if schema_type == "object":
        if not isinstance(value, dict):
            return False
        properties = schema.get("properties", {})  # type: ignore[assignment]
        if schema.get("additionalProperties") is False:
            return False if set(value) - set(properties) else _object_valid(
                value, schema, defs
            )
        return _object_valid(value, schema, defs)
    if schema_type == "array":
        return isinstance(value, list) and all(
            _matches_schema(item, schema["items"], defs)  # type: ignore[arg-type]
            for item in value
        )
    if schema_type == "string":
        if not isinstance(value, str):
            return False
        if "minLength" in schema and len(value) < int(schema["minLength"]):  # type: ignore[arg-type]
            return False
        if "maxLength" in schema and len(value) > int(schema["maxLength"]):  # type: ignore[arg-type]
            return False
        if "pattern" in schema and value:
            import re

            if re.fullmatch(str(schema["pattern"]), value) is None:
                return False
    if schema_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if schema_type == "boolean":
        return isinstance(value, bool)
    if schema_type == "null":
        return value is None
    if "enum" in schema and value not in schema["enum"]:  # type: ignore[operator]
        return False
    return not ("const" in schema and value != schema["const"])


def _object_valid(
    value: dict[str, object],
    schema: dict[str, object],
    defs: dict[str, object],
) -> bool:
    if any(key not in value for key in schema.get("required", ())):  # type: ignore[union-attr]
        return False
    properties = schema.get("properties", {})  # type: ignore[assignment]
    return all(
        _matches_schema(value[key], child, defs)
        for key, child in properties.items()
        if key in value
    )
