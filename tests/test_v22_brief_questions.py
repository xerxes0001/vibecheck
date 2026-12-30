from __future__ import annotations

import dataclasses

import pytest

from tests.fixtures.brief.builders import (
    empty_brief_inputs,
    sample_brief_inputs,
    sparse_brief_inputs,
)
from vibecheck.brief.questions import synthesize_questions
from vibecheck.models import Severity
from vibecheck.redaction import redact_text


def test_questions_cover_topics_are_grounded_and_stable() -> None:
    inputs = sample_brief_inputs()

    questions = synthesize_questions(
        inputs.graph,
        inputs.scan_report,
        inputs.lens_run,
        limit=15,
        mode="interview",
    )
    again = synthesize_questions(
        inputs.graph,
        inputs.scan_report,
        inputs.lens_run,
        limit=15,
        mode="interview",
    )

    assert 10 <= len(questions) <= 15
    assert {question.topic.value for question in questions} >= {
        "architecture",
        "data_flow",
        "security",
        "failure_modes",
        "tradeoffs",
        "operations",
    }
    files = {source.relative for source in inputs.files.all_files}
    routes = {
        f"{flow.method} {flow.path}"
        for flow in inputs.graph.flows
        if flow.path
    }
    for question in questions:
        assert question.id.startswith("q:det:")
        assert question.question
        assert question.what_it_tests
        assert question.model_answer
        assert question.honest_gap_note
        assert question.follow_up
        assert question.source.value == "deterministic"
        assert all(path in files for path in question.grounded_files)
        assert all(route in routes for route in question.grounded_routes)
    assert [question.id for question in questions] == [
        question.id for question in again
    ]
    assert len({question.id for question in questions}) == len(questions)
    assert len({question.question for question in questions}) == len(questions)


def test_mode_changes_topic_priority_order() -> None:
    inputs = sample_brief_inputs()

    overview = synthesize_questions(
        inputs.graph,
        inputs.scan_report,
        inputs.lens_run,
        limit=6,
        mode="overview",
    )
    interview = synthesize_questions(
        inputs.graph,
        inputs.scan_report,
        inputs.lens_run,
        limit=6,
        mode="interview",
    )
    review = synthesize_questions(
        inputs.graph,
        inputs.scan_report,
        inputs.lens_run,
        limit=6,
        mode="review",
    )

    assert [item.topic.value for item in overview[:3]] == [
        "data_flow",
        "security",
        "failure_modes",
    ]
    assert [item.topic.value for item in interview[:3]] == [
        "architecture",
        "data_flow",
        "security",
    ]
    assert [item.topic.value for item in review[:3]] == [
        "security",
        "operations",
        "failure_modes",
    ]


def test_limit_caps_output_and_empty_graph_returns_nothing() -> None:
    inputs = sample_brief_inputs()

    assert len(
        synthesize_questions(
            inputs.graph,
            inputs.scan_report,
            inputs.lens_run,
            limit=3,
        )
    ) == 3
    empty = empty_brief_inputs()
    assert (
        synthesize_questions(
            empty.graph,
            empty.scan_report,
            empty.lens_run,
            limit=15,
        )
        == ()
    )


def test_sparse_graph_backfills_without_fabricating_refs() -> None:
    inputs = sparse_brief_inputs()

    questions = synthesize_questions(
        inputs.graph,
        inputs.scan_report,
        limit=10,
    )

    assert 1 <= len(questions) <= 10
    assert all(question.grounded_files or question.grounded_routes for question in questions)
    graph_files = {node.file for node in inputs.graph.nodes if node.file}
    for question in questions:
        assert all(path in graph_files for path in question.grounded_files)
        assert question.grounded_routes == ()


def test_question_grounding_ignores_findings_outside_graph_and_redacts() -> None:
    inputs = sample_brief_inputs(include_secret=True)
    secret = "sk-test-1234567890abcdef"
    outside = dataclasses.replace(
        inputs.scan_report.findings[0],
        file="secrets/outside.py",
        snippet=secret,
        title=f"Leaked {secret}",
    )
    scan_report = dataclasses.replace(
        inputs.scan_report,
        findings=(outside, *inputs.scan_report.findings),
    )
    sensitive_nodes = tuple(
        dataclasses.replace(
            node,
            file=f"src/{secret}.py",
            role_summary=f"handles {secret}",
        )
        if node.file == "src/orders.py"
        else node
        for node in inputs.graph.nodes
    )
    graph = dataclasses.replace(inputs.graph, nodes=sensitive_nodes)

    questions = synthesize_questions(
        graph,
        scan_report,
        inputs.lens_run,
        limit=15,
    )

    graph_files = {
        redact_text(node.file) for node in graph.nodes if node.file
    }
    for question in questions:
        assert all(path in graph_files for path in question.grounded_files)
        assert secret not in repr(question)


def test_invalid_limit_raises() -> None:
    inputs = sample_brief_inputs()
    with pytest.raises(ValueError):
        synthesize_questions(
            inputs.graph,
            inputs.scan_report,
            inputs.lens_run,
            limit=True,  # type: ignore[arg-type]
        )


def test_high_signal_topics_prefer_real_evidence() -> None:
    inputs = sample_brief_inputs()
    questions = synthesize_questions(
        inputs.graph,
        inputs.scan_report,
        inputs.lens_run,
        limit=15,
    )

    flow_questions = [
        item for item in questions if item.topic.value == "data_flow"
    ]
    security_questions = [
        item for item in questions if item.topic.value == "security"
    ]
    failure_questions = [
        item for item in questions if item.topic.value == "failure_modes"
    ]

    assert flow_questions[0].grounded_routes == ("POST /orders",)
    assert all(question.grounded_files for question in security_questions)
    assert any(
        any(
            finding.severity is Severity.FIX_NOW
            for finding in inputs.scan_report.findings
            if finding.file in question.grounded_files
        )
        for question in security_questions
    )
    assert all(question.grounded_files for question in failure_questions)
