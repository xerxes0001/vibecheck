"""Frozen BriefReport 2.2 models and strict deterministic serialization."""

from __future__ import annotations

import json
from collections.abc import Mapping

from vibecheck.brief.model_parse import (
    _ai_sections_from_dict,
    _ai_status_from_dict,
    _expect_bool,
    _expect_enum,
    _expect_keys,
    _expect_list,
    _expect_object,
    _expect_str,
    _expect_str_tuple,
    _flow_from_dict,
    _overview_from_dict,
    _posture_from_dict,
    _question_from_dict,
    _reading_step_from_dict,
)
from vibecheck.brief.model_types import (
    BRIEF_MAX_FLOWS,
    BRIEF_MAX_READING_STEPS,
    BRIEF_SCHEMA_VERSION,
    BRIEF_WARNINGS_MAX,
    DEFAULT_AI_MAX_FILES,
    DEFAULT_MAX_QUESTIONS,
    MAX_EXCLUDED_REFS,
    MAX_QUESTIONS,
    AIBriefStatus,
    BriefMode,
    BriefReport,
    EngineeringPosture,
    FlowWalkthrough,
    QuestionSource,
    ReadingTourStep,
    StudyDifficulty,
    StudyQuestion,
    StudyTopic,
    SystemOverview,
)
from vibecheck.models import JsonValue, model_to_dict


def brief_to_dict(report: BriefReport) -> dict[str, JsonValue]:
    """Serialize *report* with declaration-order keys and no omitted fields."""
    data = model_to_dict(report)
    if not isinstance(data, dict):
        raise TypeError("BriefReport must serialize to an object")
    return data


def brief_to_json(report: BriefReport) -> str:
    """Serialize *report* as compact deterministic JSON."""
    return json.dumps(
        brief_to_dict(report), separators=(",", ":"), ensure_ascii=False
    )


def brief_from_dict(data: Mapping[str, JsonValue]) -> BriefReport:
    """Deserialize a strict schema 2.2 BriefReport or raise ``ValueError``."""
    try:
        mapping = _expect_object(data, "brief")
        _expect_keys(mapping, BriefReport, "brief")
        schema_version = _expect_str(
            mapping["schema_version"], "schema_version"
        )
        if schema_version != BRIEF_SCHEMA_VERSION:
            raise ValueError(
                f"unsupported brief schema_version: {schema_version!r}"
            )
        flows = _expect_list(mapping["flows"], "flows")
        reading_tour = _expect_list(
            mapping["reading_tour"], "reading_tour"
        )
        questions = _expect_list(mapping["questions"], "questions")
        return BriefReport(
            schema_version=schema_version,
            generated_at=_expect_str(
                mapping["generated_at"], "generated_at"
            ),
            target=_expect_str(mapping["target"], "target"),
            mode=_expect_enum(  # type: ignore[arg-type]
                mapping["mode"], BriefMode, "mode"
            ),
            ai_enriched=_expect_bool(
                mapping["ai_enriched"], "ai_enriched"
            ),
            ai_status=_ai_status_from_dict(
                mapping["ai_status"], "ai_status"
            ),
            overview=_overview_from_dict(
                mapping["overview"], "overview"
            ),
            flows=tuple(
                _flow_from_dict(item, f"flows[{index}]")
                for index, item in enumerate(flows)
            ),
            reading_tour=tuple(
                _reading_step_from_dict(
                    item, f"reading_tour[{index}]"
                )
                for index, item in enumerate(reading_tour)
            ),
            posture=_posture_from_dict(mapping["posture"], "posture"),
            questions=tuple(
                _question_from_dict(item, f"questions[{index}]")
                for index, item in enumerate(questions)
            ),
            mermaid=_expect_str(mapping["mermaid"], "mermaid"),
            excluded_symbols=_expect_str_tuple(
                mapping["excluded_symbols"], "excluded_symbols"
            ),
            excluded_routes=_expect_str_tuple(
                mapping["excluded_routes"], "excluded_routes"
            ),
            ai_sections=_ai_sections_from_dict(mapping["ai_sections"]),
            warnings=_expect_str_tuple(mapping["warnings"], "warnings"),
            incomplete=_expect_bool(mapping["incomplete"], "incomplete"),
        )
    except TypeError as exc:
        raise ValueError(str(exc)) from exc


__all__ = [
    "BRIEF_MAX_FLOWS",
    "BRIEF_MAX_READING_STEPS",
    "BRIEF_SCHEMA_VERSION",
    "BRIEF_WARNINGS_MAX",
    "DEFAULT_AI_MAX_FILES",
    "DEFAULT_MAX_QUESTIONS",
    "MAX_EXCLUDED_REFS",
    "MAX_QUESTIONS",
    "AIBriefStatus",
    "BriefMode",
    "BriefReport",
    "EngineeringPosture",
    "FlowWalkthrough",
    "QuestionSource",
    "ReadingTourStep",
    "StudyDifficulty",
    "StudyQuestion",
    "StudyTopic",
    "SystemOverview",
    "brief_from_dict",
    "brief_to_dict",
    "brief_to_json",
]
