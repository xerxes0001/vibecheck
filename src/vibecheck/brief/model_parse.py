"""Strict schema 2.2 field parsers for BriefReport."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import fields
from enum import Enum
from types import MappingProxyType

from vibecheck.brief.model_types import (
    AIBriefStatus,
    EngineeringPosture,
    FlowWalkthrough,
    QuestionSource,
    ReadingTourStep,
    StudyDifficulty,
    StudyQuestion,
    StudyTopic,
    SystemOverview,
)
from vibecheck.graph.models import Layer, LensScorecard, LensStatus
from vibecheck.models import AIState, DeployReadiness, DeployState, Severity

_ALLOWED_AI_SECTIONS = ("overview", "interview", "review")
_ALLOWED_AUTH_STATUSES = frozenset({"guarded", "unguarded", "unknown"})


def _expect_object(value: object, label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise TypeError(f"{label} must be an object")
    return value


def _expect_keys(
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


def _optional_str(value: object, label: str) -> str | None:
    if value is None:
        return None
    return _expect_str(value, label)


def _expect_bool(value: object, label: str) -> bool:
    if not isinstance(value, bool):
        raise TypeError(f"{label} must be a boolean")
    return value


def _expect_int(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{label} must be an integer")
    return value


def _expect_list(value: object, label: str) -> list[object]:
    if not isinstance(value, list):
        raise TypeError(f"{label} must be an array")
    return value


def _expect_str_tuple(value: object, label: str) -> tuple[str, ...]:
    return tuple(
        _expect_str(item, f"{label}[{index}]")
        for index, item in enumerate(_expect_list(value, label))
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


def _ai_status_from_dict(value: object, label: str) -> AIBriefStatus:
    data = _expect_object(value, label)
    _expect_keys(data, AIBriefStatus, label)
    return AIBriefStatus(
        requested=_expect_bool(data["requested"], f"{label}.requested"),
        dry_run=_expect_bool(data["dry_run"], f"{label}.dry_run"),
        state=_expect_enum(data["state"], AIState, f"{label}.state"),  # type: ignore[arg-type]
        provider=_optional_str(data["provider"], f"{label}.provider"),
        model=_optional_str(data["model"], f"{label}.model"),
        files_considered=_expect_int(
            data["files_considered"], f"{label}.files_considered"
        ),
        token_estimate=_expect_int(
            data["token_estimate"], f"{label}.token_estimate"
        ),
        reason=_expect_str(data["reason"], f"{label}.reason"),
        dropped_references=_expect_int(
            data["dropped_references"], f"{label}.dropped_references"
        ),
        warnings=_expect_str_tuple(data["warnings"], f"{label}.warnings"),
    )


def _overview_from_dict(value: object, label: str) -> SystemOverview:
    data = _expect_object(value, label)
    _expect_keys(data, SystemOverview, label)
    return SystemOverview(
        stack=_expect_str_tuple(data["stack"], f"{label}.stack"),
        architecture_pattern=_expect_str(
            data["architecture_pattern"], f"{label}.architecture_pattern"
        ),
        layer_inventory=_expect_str_tuple(
            data["layer_inventory"], f"{label}.layer_inventory"
        ),
        entrypoints=_expect_str_tuple(
            data["entrypoints"], f"{label}.entrypoints"
        ),
        external_services=_expect_str_tuple(
            data["external_services"], f"{label}.external_services"
        ),
        env_contract_summary=_expect_str_tuple(
            data["env_contract_summary"], f"{label}.env_contract_summary"
        ),
        elevator_pitch=_expect_str(
            data["elevator_pitch"], f"{label}.elevator_pitch"
        ),
    )


def _flow_from_dict(value: object, label: str) -> FlowWalkthrough:
    data = _expect_object(value, label)
    _expect_keys(data, FlowWalkthrough, label)
    auth_status = _expect_str(data["auth_status"], f"{label}.auth_status")
    if auth_status not in _ALLOWED_AUTH_STATUSES:
        raise ValueError(
            f"{label}.auth_status has invalid value: {auth_status!r}"
        )
    return FlowWalkthrough(
        id=_expect_str(data["id"], f"{label}.id"),
        title=_expect_str(data["title"], f"{label}.title"),
        entry=_expect_str(data["entry"], f"{label}.entry"),
        exit=_expect_str(data["exit"], f"{label}.exit"),
        method=_expect_str(data["method"], f"{label}.method"),
        path=_expect_str(data["path"], f"{label}.path"),
        steps=_expect_str_tuple(data["steps"], f"{label}.steps"),
        auth_status=auth_status,
        env_vars=_expect_str_tuple(data["env_vars"], f"{label}.env_vars"),
        risks=_expect_str_tuple(data["risks"], f"{label}.risks"),
        risk=_optional_severity(data["risk"], f"{label}.risk"),
    )


def _reading_step_from_dict(value: object, label: str) -> ReadingTourStep:
    data = _expect_object(value, label)
    _expect_keys(data, ReadingTourStep, label)
    return ReadingTourStep(
        step=_expect_int(data["step"], f"{label}.step"),
        file=_expect_str(data["file"], f"{label}.file"),
        layer=_expect_enum(data["layer"], Layer, f"{label}.layer"),  # type: ignore[arg-type]
        why_read_first=_expect_str(
            data["why_read_first"], f"{label}.why_read_first"
        ),
        what_it_owns=_expect_str(data["what_it_owns"], f"{label}.what_it_owns"),
        upstream_callers=_expect_str_tuple(
            data["upstream_callers"], f"{label}.upstream_callers"
        ),
        downstream_targets=_expect_str_tuple(
            data["downstream_targets"], f"{label}.downstream_targets"
        ),
        env_vars=_expect_str_tuple(data["env_vars"], f"{label}.env_vars"),
        key_risks=_expect_str_tuple(data["key_risks"], f"{label}.key_risks"),
        check_understanding_prompt=_expect_str(
            data["check_understanding_prompt"],
            f"{label}.check_understanding_prompt",
        ),
    )


def _readiness_from_dict(value: object, label: str) -> DeployReadiness:
    data = _expect_object(value, label)
    _expect_keys(data, DeployReadiness, label)
    return DeployReadiness(
        state=_expect_enum(data["state"], DeployState, f"{label}.state"),  # type: ignore[arg-type]
        label=_expect_str(data["label"], f"{label}.label"),
        reasons=_expect_str_tuple(data["reasons"], f"{label}.reasons"),
        fix_now_count=_expect_int(
            data["fix_now_count"], f"{label}.fix_now_count"
        ),
        fix_soon_count=_expect_int(
            data["fix_soon_count"], f"{label}.fix_soon_count"
        ),
        critical_secret_count=_expect_int(
            data["critical_secret_count"], f"{label}.critical_secret_count"
        ),
        incomplete=_expect_bool(data["incomplete"], f"{label}.incomplete"),
    )


def _scorecard_from_dict(value: object, label: str) -> LensScorecard:
    data = _expect_object(value, label)
    _expect_keys(data, LensScorecard, label)
    return LensScorecard(
        lens=_expect_str(data["lens"], f"{label}.lens"),
        title=_expect_str(data["title"], f"{label}.title"),
        status=_expect_enum(data["status"], LensStatus, f"{label}.status"),  # type: ignore[arg-type]
        score=_expect_int(data["score"], f"{label}.score"),
        finding_count=_expect_int(
            data["finding_count"], f"{label}.finding_count"
        ),
        fix_now=_expect_int(data["fix_now"], f"{label}.fix_now"),
        fix_soon=_expect_int(data["fix_soon"], f"{label}.fix_soon"),
        minor=_expect_int(data["minor"], f"{label}.minor"),
        rationale=_expect_str(data["rationale"], f"{label}.rationale"),
        top_rules=_expect_str_tuple(data["top_rules"], f"{label}.top_rules"),
    )


def _posture_from_dict(value: object, label: str) -> EngineeringPosture:
    data = _expect_object(value, label)
    _expect_keys(data, EngineeringPosture, label)
    scorecards = _expect_list(
        data["lens_scorecards"], f"{label}.lens_scorecards"
    )
    return EngineeringPosture(
        deploy_readiness=_readiness_from_dict(
            data["deploy_readiness"], f"{label}.deploy_readiness"
        ),
        lens_scorecards=tuple(
            _scorecard_from_dict(item, f"{label}.lens_scorecards[{index}]")
            for index, item in enumerate(scorecards)
        ),
        strengths=_expect_str_tuple(data["strengths"], f"{label}.strengths"),
        gaps=_expect_str_tuple(data["gaps"], f"{label}.gaps"),
        next_steps=_expect_str_tuple(
            data["next_steps"], f"{label}.next_steps"
        ),
    )


def _question_from_dict(value: object, label: str) -> StudyQuestion:
    data = _expect_object(value, label)
    _expect_keys(data, StudyQuestion, label)
    return StudyQuestion(
        id=_expect_str(data["id"], f"{label}.id"),
        topic=_expect_enum(data["topic"], StudyTopic, f"{label}.topic"),  # type: ignore[arg-type]
        difficulty=_expect_enum(  # type: ignore[arg-type]
            data["difficulty"], StudyDifficulty, f"{label}.difficulty"
        ),
        grounded_files=_expect_str_tuple(
            data["grounded_files"], f"{label}.grounded_files"
        ),
        grounded_routes=_expect_str_tuple(
            data["grounded_routes"], f"{label}.grounded_routes"
        ),
        question=_expect_str(data["question"], f"{label}.question"),
        what_it_tests=_expect_str(
            data["what_it_tests"], f"{label}.what_it_tests"
        ),
        model_answer=_expect_str(data["model_answer"], f"{label}.model_answer"),
        honest_gap_note=_expect_str(
            data["honest_gap_note"], f"{label}.honest_gap_note"
        ),
        follow_up=_expect_str(data["follow_up"], f"{label}.follow_up"),
        source=_expect_enum(  # type: ignore[arg-type]
            data["source"], QuestionSource, f"{label}.source"
        ),
    )


def _ai_sections_from_dict(value: object) -> Mapping[str, str]:
    data = _expect_object(value, "ai_sections")
    unknown = sorted(set(data) - set(_ALLOWED_AI_SECTIONS))
    if unknown:
        raise ValueError(
            f"ai_sections has unknown fields: {', '.join(unknown)}"
        )
    return MappingProxyType(
        {
            key: _expect_str(data[key], f"ai_sections.{key}")
            for key in _ALLOWED_AI_SECTIONS
            if key in data
        }
    )
