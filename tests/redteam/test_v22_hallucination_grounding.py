"""Grounding, hallucination rejection, and strict enum/schema enforcement."""

from __future__ import annotations

import json
import sys
from dataclasses import replace
from pathlib import Path

import pytest

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "fixtures" / "redteam" / "v22"),
)

from builders import ai_inputs

from vibecheck.brief.ai_coach import parse_ai_coach_response
from vibecheck.brief.models import brief_from_dict, brief_to_dict


def test_parse_ai_response_drops_every_hallucinated_file_symbol_and_route() -> None:
    inputs = ai_inputs()
    ghost_secret = f"src/{inputs.payloads['secret_aws']}.py"
    response = json.dumps(
        {
            "sections": {
                "overview": "UNTRUSTED SECTION OVERVIEW",
                "review": "UNTRUSTED SECTION REVIEW",
                "invented": "must be ignored",
            },
            "questions": [
                {
                    "topic": "security",
                    "difficulty": "core",
                    "grounded_files": [
                        "app.py",
                        "app.py#run_app",
                        "src\\child.py",
                        "src/ghost.py",
                        "app.py#ghost_symbol",
                        "app.py#",
                        "/etc/passwd",
                        "../outside.py",
                        ghost_secret,
                    ],
                    "grounded_routes": [
                        "GET /api/run",
                        "get /api/run",
                        "POST /api/ghost",
                        "GET /api/run?debug=1",
                        "TRACE /api/run",
                    ],
                    "question": "How is the route protected?",
                    "what_it_tests": "Auth boundary reasoning.",
                    "model_answer": "Trace the request.",
                    "honest_gap_note": "Static evidence only.",
                    "follow_up": "Which guard is missing?",
                    "unknown_field": "ignored",
                },
                {
                    "topic": "architecture",
                    "difficulty": "deep_dive",
                    "grounded_files": ["src/only-ghost.py"],
                    "grounded_routes": ["DELETE /api/ghost"],
                    "question": "Only hallucinated references.",
                },
                {
                    "topic": "not-a-topic",
                    "difficulty": "core",
                    "grounded_files": ["app.py"],
                    "grounded_routes": [],
                    "question": "Unknown topic must be rejected.",
                },
                {
                    "topic": "security",
                    "difficulty": "not-a-difficulty",
                    "grounded_files": ["app.py"],
                    "grounded_routes": [],
                    "question": "Unknown difficulty must be rejected.",
                },
                {
                    "topic": "security",
                    "difficulty": "core",
                    "grounded_files": [],
                    "grounded_routes": [],
                    "question": "No references must be rejected.",
                },
            ],
        }
    )

    result = parse_ai_coach_response(
        response,
        graph=inputs.graph,
        files=inputs.files,
        mode="interview",
        max_questions=10,
    )

    assert set(result.sections) == {"overview", "review"}
    assert len(result.questions) == 1
    retained = result.questions[0]
    assert retained.grounded_files == ("app.py", "app.py#run_app", "src/child.py")
    assert retained.grounded_routes == ("GET /api/run",)
    assert "ghost" not in json.dumps(brief_to_dict(inputs.brief), ensure_ascii=False)
    assert "ghost" not in retained.question.lower()
    masked_secret_refs = [
        item for item in result.excluded_symbols if "AKIA" in item
    ]
    assert len(masked_secret_refs) == 1
    assert "*" in masked_secret_refs[0]
    assert inputs.payloads["secret_aws"] not in masked_secret_refs[0]
    assert set(result.excluded_symbols) - set(masked_secret_refs) == {
        "../outside.py",
        "/etc/passwd",
        "app.py#",
        "app.py#ghost_symbol",
        "src/ghost.py",
        "src/only-ghost.py",
    }
    assert set(result.excluded_routes) == {
        "DELETE /api/ghost",
        "GET /api/run?debug=1",
        "POST /api/ghost",
        "TRACE /api/run",
    }
    assert inputs.payloads["secret_aws"] not in json.dumps(
        result.excluded_symbols
    )
    assert any("ungrounded" in warning.lower() for warning in result.warnings)


def test_ungrounded_reference_lists_are_deterministic_sorted_and_capped() -> None:
    inputs = ai_inputs()
    secret = inputs.payloads["secret_aws"]
    response = json.dumps(
        {
            "questions": [
                {
                    "topic": "architecture",
                    "difficulty": "core",
                    "grounded_files": [
                        "app.py",
                        *[f"ghost/file_{index:03d}.py" for index in range(70)],
                        f"ghost/{secret}.py",
                    ],
                    "grounded_routes": [
                        "GET /api/run",
                        *[f"GET /api/ghost/{index:03d}" for index in range(70)],
                    ],
                    "question": "Keep only grounded facts.",
                }
            ]
        }
    )

    result = parse_ai_coach_response(
        response,
        graph=inputs.graph,
        files=inputs.files,
        max_questions=10,
    )

    assert len(result.excluded_symbols) == 50
    assert list(result.excluded_symbols) == sorted(set(result.excluded_symbols))
    assert len(result.excluded_routes) == 50
    assert list(result.excluded_routes) == sorted(set(result.excluded_routes))
    assert secret not in json.dumps(result.excluded_symbols)
    assert result.questions[0].grounded_files == ("app.py",)
    assert result.questions[0].grounded_routes == ("GET /api/run",)


def test_strict_brief_schema_rejects_unknown_fields_and_enums() -> None:
    report = ai_inputs().brief
    valid = json.loads(json.dumps(brief_to_dict(report)))

    mutations = []

    top_unknown = json.loads(json.dumps(valid))
    top_unknown["extra"] = True
    mutations.append(top_unknown)

    nested_unknown = json.loads(json.dumps(valid))
    nested_unknown["overview"]["extra"] = "x"
    mutations.append(nested_unknown)

    bad_mode = json.loads(json.dumps(valid))
    bad_mode["mode"] = "root"
    mutations.append(bad_mode)

    bad_topic = json.loads(json.dumps(valid))
    bad_topic["questions"][0]["topic"] = "root"
    mutations.append(bad_topic)

    bad_risk = json.loads(json.dumps(valid))
    bad_risk["flows"][0]["risk"] = "catastrophic"
    mutations.append(bad_risk)

    bad_ai_key = json.loads(json.dumps(valid))
    bad_ai_key["ai_sections"] = {"unknown": "text"}
    mutations.append(bad_ai_key)

    for mutation in mutations:
        with pytest.raises(ValueError):
            brief_from_dict(mutation)

    assert replace(report, target="renamed").target == "renamed"
