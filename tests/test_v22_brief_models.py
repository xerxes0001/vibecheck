from __future__ import annotations

import json
from dataclasses import FrozenInstanceError, fields
from types import MappingProxyType

import pytest

from vibecheck.brief.models import (
    BRIEF_SCHEMA_VERSION,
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
    brief_from_dict,
    brief_to_dict,
    brief_to_json,
)
from vibecheck.graph.models import Layer, LensScorecard, LensStatus
from vibecheck.models import AIState, DeployReadiness, DeployState, Severity


def _populated_report() -> BriefReport:
    return BriefReport(
        generated_at="2026-12-27T00:00:00Z",
        target="messy-app",
        mode=BriefMode.INTERVIEW,
        ai_enriched=True,
        ai_status=AIBriefStatus(
            requested=True,
            dry_run=False,
            state=AIState.COMPLETED,
            provider="openai-compatible",
            model="test-model",
            files_considered=3,
            token_estimate=640,
            reason="completed",
            dropped_references=1,
            warnings=("one ungrounded reference was dropped",),
        ),
        overview=SystemOverview(
            stack=("Python", "FastAPI"),
            architecture_pattern="Layered API service",
            layer_inventory=("api: 2", "data: 1"),
            entrypoints=("app.py",),
            external_services=("Payment API",),
            env_contract_summary=("DATABASE_URL: read in 1 file(s)",),
            elevator_pitch="A small service with a route layer and database.",
        ),
        flows=(
            FlowWalkthrough(
                id="flow:abc",
                title="POST /orders",
                entry="app.py",
                exit="orders",
                method="POST",
                path="/orders",
                steps=("The client calls POST /orders.", "The route writes orders."),
                auth_status="guarded",
                env_vars=("DATABASE_URL",),
                risks=("SQL writes are not bounded.",),
                risk=Severity.FIX_SOON,
            ),
        ),
        reading_tour=(
            ReadingTourStep(
                step=1,
                file="app.py",
                layer=Layer.API,
                why_read_first="Defines the API routes.",
                what_it_owns="service module exporting create_order",
                upstream_callers=("src/client.ts",),
                downstream_targets=("orders",),
                env_vars=("DATABASE_URL",),
                key_risks=("SQL writes are not bounded.",),
                check_understanding_prompt="Explain how an order reaches the database.",
            ),
        ),
        posture=EngineeringPosture(
            deploy_readiness=DeployReadiness(
                state=DeployState.FIX_BEFORE_LAUNCH,
                label="FIX BEFORE LAUNCH",
                reasons=("1 fix-soon issue(s) to review before launch",),
                fix_soon_count=1,
            ),
            lens_scorecards=(
                LensScorecard(
                    lens="architecture",
                    title="Architecture",
                    status=LensStatus.WARN,
                    score=90,
                    finding_count=1,
                    fix_soon=1,
                    rationale="1 finding(s): 0 fix_now, 1 fix_soon, 0 minor.",
                    top_rules=("vibecheck.lens.architecture.god-module",),
                ),
            ),
            strengths=("All routes are grouped by feature.",),
            gaps=("One architecture concern remains.",),
            next_steps=("Split the large route module.",),
        ),
        questions=(
            StudyQuestion(
                id="q:det:security:12345678",
                topic=StudyTopic.SECURITY,
                difficulty=StudyDifficulty.DEEP_DIVE,
                grounded_files=("app.py",),
                grounded_routes=("POST /orders",),
                question="How is POST /orders protected?",
                what_it_tests="Authorization enforcement.",
                model_answer="The route is guarded by authentication.",
                honest_gap_note="The graph shows a guard edge, not the policy.",
                follow_up="Where is the authentication middleware configured?",
                source=QuestionSource.DETERMINISTIC,
            ),
        ),
        mermaid="flowchart LR\n  a --> b\n",
        excluded_symbols=("secret_helper",),
        excluded_routes=("GET /debug",),
        ai_sections=MappingProxyType({"interview": "Talk through the request path."}),
        warnings=("graph was incomplete",),
        incomplete=True,
    )


def test_constants_and_enum_values_match_contract() -> None:
    assert BRIEF_SCHEMA_VERSION == "2.2"
    assert DEFAULT_MAX_QUESTIONS == 12
    assert MAX_QUESTIONS == 30
    assert DEFAULT_AI_MAX_FILES == 8
    assert MAX_EXCLUDED_REFS == 50
    assert [item.value for item in BriefMode] == ["overview", "interview", "review"]
    assert [item.value for item in StudyTopic] == [
        "architecture",
        "data_flow",
        "security",
        "failure_modes",
        "tradeoffs",
        "operations",
    ]
    assert [item.value for item in StudyDifficulty] == [
        "core",
        "deep_dive",
        "curveball",
    ]
    assert [item.value for item in QuestionSource] == ["deterministic", "ai"]


def test_brief_report_defaults_and_field_order() -> None:
    report = BriefReport()

    assert report.schema_version == "2.2"
    assert [item.name for item in fields(BriefReport)] == [
        "schema_version",
        "generated_at",
        "target",
        "mode",
        "ai_enriched",
        "ai_status",
        "overview",
        "flows",
        "reading_tour",
        "posture",
        "questions",
        "mermaid",
        "excluded_symbols",
        "excluded_routes",
        "ai_sections",
        "warnings",
        "incomplete",
    ]
    assert report.mode is BriefMode.OVERVIEW
    assert report.ai_enriched is False
    assert report.ai_status.state is AIState.DISABLED
    assert report.overview == SystemOverview()
    assert report.posture.deploy_readiness.state is DeployState.FIX_BEFORE_LAUNCH
    assert report.posture.deploy_readiness.label == "FIX BEFORE LAUNCH"
    assert report.posture.deploy_readiness.reasons == (
        "brief readiness is unknown",
    )
    assert report.posture.deploy_readiness.incomplete is True
    assert report.ai_sections == {}
    with pytest.raises(TypeError):
        report.ai_sections["overview"] = "x"  # type: ignore[index]
    with pytest.raises(FrozenInstanceError):
        report.target = "changed"  # type: ignore[misc]


def test_round_trip_preserves_every_nested_model() -> None:
    report = _populated_report()

    data = brief_to_dict(report)
    encoded = brief_to_json(report)
    decoded = json.loads(encoded)

    assert brief_from_dict(decoded) == report
    assert decoded == data
    assert encoded == json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    assert not encoded.endswith("\n")
    assert list(data) == [item.name for item in fields(BriefReport)]
    assert list(data["overview"]) == [item.name for item in fields(SystemOverview)]
    assert decoded["mode"] == "interview"
    assert decoded["questions"][0]["topic"] == "security"


def test_strict_deserializer_rejects_bad_input() -> None:
    valid = brief_to_dict(BriefReport())

    with pytest.raises(ValueError, match="schema_version"):
        brief_from_dict({**valid, "schema_version": "2.1"})
    with pytest.raises(ValueError, match="unknown"):
        brief_from_dict({**valid, "extra": 1})
    missing = dict(valid)
    missing.pop("target")
    with pytest.raises(ValueError, match="missing"):
        brief_from_dict(missing)
    with pytest.raises(ValueError, match="mode"):
        brief_from_dict({**valid, "mode": "invalid"})
    with pytest.raises(ValueError, match="ai_sections"):
        brief_from_dict({**valid, "ai_sections": {"other": "x"}})
    with pytest.raises(ValueError, match="boolean"):
        brief_from_dict({**valid, "incomplete": "false"})
    with pytest.raises(ValueError, match="flows"):
        brief_from_dict({**valid, "flows": {}})

    populated = brief_to_dict(_populated_report())
    bad_flow = json.loads(json.dumps(populated))
    bad_flow["flows"][0]["auth_status"] = "maybe"
    with pytest.raises(ValueError, match="auth_status"):
        brief_from_dict(bad_flow)
    bad_overview = json.loads(json.dumps(populated))
    bad_overview["overview"]["stack"] = "Python"
    with pytest.raises(ValueError, match="overview.stack"):
        brief_from_dict(bad_overview)
