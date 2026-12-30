from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest

from tests.fixtures.brief.builders import (
    empty_brief_inputs,
    sample_brief_inputs,
    sparse_brief_inputs,
)
from vibecheck.brief.engine import BriefInputs, build_brief, collect_brief_inputs
from vibecheck.brief.models import BriefReport, brief_to_json
from vibecheck.config import load_config
from vibecheck.graph.models import Layer, RequestFlow
from vibecheck.models import DeployState, Severity


def test_build_brief_is_deterministic_and_section_complete() -> None:
    inputs = sample_brief_inputs()

    report = build_brief(
        inputs.graph, inputs.scan_report, inputs.lens_run
    )
    again = build_brief(
        inputs.graph, inputs.scan_report, inputs.lens_run
    )

    assert report == again
    assert report.schema_version == "2.2"
    assert report.target == "messy-app"
    assert report.generated_at == "2026-12-27T00:00:00Z"
    assert report.overview.stack == ("Python", "Flask")
    assert report.overview.architecture_pattern
    assert report.overview.layer_inventory
    assert report.overview.entrypoints == ("src/client.py",)
    assert report.overview.external_services == ("Payments API",)
    assert report.overview.env_contract_summary == (
        "API_TOKEN: read in 1 file(s)",
        "DATABASE_URL: read in 1 file(s)",
    )
    assert report.overview.elevator_pitch.count(".") >= 2
    assert len(report.flows) == 1
    assert report.flows[0].title == "POST /orders"
    assert report.flows[0].auth_status == "guarded"
    assert report.flows[0].risk is Severity.FIX_NOW
    assert all(not step[0].isdigit() for step in report.flows[0].steps)
    assert len(report.reading_tour) == 2
    assert [step.step for step in report.reading_tour] == [1, 2]
    assert report.reading_tour[0].layer is Layer.API
    assert report.reading_tour[0].why_read_first
    assert report.reading_tour[0].what_it_owns
    assert report.reading_tour[0].key_risks
    assert report.reading_tour[0].check_understanding_prompt
    assert [card.lens for card in report.posture.lens_scorecards] == [
        "architecture",
        "boundaries",
        "ops",
        "reliability",
    ]
    assert report.posture.deploy_readiness.state is DeployState.DO_NOT_DEPLOY
    assert report.posture.gaps
    assert report.posture.next_steps
    assert 10 <= len(report.questions) <= 15
    assert len(report.mermaid.splitlines()) <= 200
    assert report.ai_status.state.value == "disabled"
    assert report.incomplete is False


def test_build_brief_rejects_bad_question_count_and_mode() -> None:
    inputs = sample_brief_inputs()

    for count in (0, 31, True):
        with pytest.raises(ValueError):
            build_brief(
                inputs.graph,
                inputs.scan_report,
                inputs.lens_run,
                max_questions=count,
            )
    with pytest.raises(ValueError):
        build_brief(
            inputs.graph,
            inputs.scan_report,
            inputs.lens_run,
            mode="not-a-mode",
        )


def test_flows_are_risk_ordered_and_capped() -> None:
    inputs = sample_brief_inputs()
    flows = tuple(
        dataclasses.replace(
            inputs.graph.flows[0],
            id=f"flow:{index}",
            method="GET",
            path=f"/item/{index}",
            risk=(
                Severity.FIX_NOW
                if index == 0
                else Severity.MINOR
                if index == 7
                else None
            ),
        )
        for index in range(10)
    )
    graph = dataclasses.replace(inputs.graph, flows=flows)

    report = build_brief(graph, inputs.scan_report, inputs.lens_run)

    assert len(report.flows) == 8
    assert [flow.id for flow in report.flows[:2]] == [
        "flow:0",
        "flow:7",
    ]
    assert report.flows[0].risk is Severity.FIX_NOW
    assert report.flows[1].risk is Severity.MINOR


def test_empty_and_sparse_graphs_stay_honest() -> None:
    empty = empty_brief_inputs()
    report = build_brief(empty.graph, empty.scan_report, None)

    assert report.target == "empty"
    assert report.flows == ()
    assert report.reading_tour == ()
    assert report.questions == ()
    assert report.posture.deploy_readiness.state is DeployState.READY_TO_SHIP
    assert report.overview.elevator_pitch

    sparse = sparse_brief_inputs()
    sparse_report = build_brief(sparse.graph, sparse.scan_report, None)
    assert sparse_report.questions
    assert [card.lens for card in sparse_report.posture.lens_scorecards] == [
        "architecture",
        "boundaries",
        "ops",
        "reliability",
    ]


def test_brief_is_redacted_and_incomplete_propagates() -> None:
    inputs = sample_brief_inputs(include_secret=True)
    secret = "sk-test-1234567890abcdef"
    metrics = dataclasses.replace(
        inputs.graph.metrics,
        warnings=(f"credential leak: {secret}",),
    )
    graph = dataclasses.replace(
        inputs.graph, metrics=metrics, incomplete=True
    )
    sensitive_card = dataclasses.replace(
        inputs.lens_run.scorecards[0],
        title=f"Architecture {secret}",
        rationale=f"leaked {secret}",
        top_rules=(secret,),
    )
    lens_run = dataclasses.replace(
        inputs.lens_run,
        scorecards=(
            sensitive_card,
            *inputs.lens_run.scorecards[1:],
        ),
    )
    scan_report = dataclasses.replace(
        inputs.scan_report,
        summary=dataclasses.replace(inputs.scan_report.summary, incomplete=True),
    )

    report = build_brief(graph, scan_report, lens_run)

    encoded = brief_to_json(report)
    assert secret not in encoded
    assert report.incomplete is True
    assert len(report.warnings) <= 25
    assert any("credential leak" in warning for warning in report.warnings)
    assert report.overview.elevator_pitch


def test_lens_incompleteness_and_missing_scorecards_are_recorded() -> None:
    inputs = sample_brief_inputs()
    incomplete_results = tuple(
        dataclasses.replace(result, incomplete=True)
        for result in inputs.lens_run.results[:1]
    )
    lens_run = dataclasses.replace(
        inputs.lens_run,
        scorecards=inputs.lens_run.scorecards[:1],
        results=incomplete_results,
    )
    graph = dataclasses.replace(
        inputs.graph,
        lens_scorecards=(),
        metrics=dataclasses.replace(inputs.graph.metrics, warnings=()),
    )

    report = build_brief(
        graph,
        inputs.scan_report,
        lens_run,
        max_questions=12,
    )

    assert report.incomplete is True
    assert [card.lens for card in report.posture.lens_scorecards] == [
        "architecture"
    ]
    assert any("scorecard" in gap.lower() for gap in report.posture.gaps)
    assert any(
        "incomplete" in warning.lower() for warning in report.warnings
    )


def test_collect_brief_inputs_uses_real_pipeline_without_source_parsing(
    tmp_path: Path,
) -> None:
    root = tmp_path / "empty-project"
    root.mkdir()
    config = dataclasses.replace(
        load_config(root),
        cache_enabled=False,
        offline=True,
    )

    inputs = collect_brief_inputs(root, config=config)

    assert isinstance(inputs, BriefInputs)
    assert inputs.graph.target == "empty-project"
    assert inputs.graph.nodes == ()
    assert len(inputs.lens_run.scorecards) == 4
    assert inputs.scan_report.summary.total == len(inputs.scan_report.findings)
    assert inputs.files.all_files == ()


@pytest.mark.parametrize(
    "sample_name",
    ["messy_app", "clean_react_vite_ts", "insecure_app"],
)
def test_collect_brief_inputs_covers_repository_samples(
    sample_name: str,
) -> None:
    root = Path(__file__).resolve().parents[1] / "samples" / sample_name
    config = dataclasses.replace(
        load_config(root),
        cache_enabled=False,
        offline=True,
    )

    inputs = collect_brief_inputs(root, config=config)
    report = build_brief(
        inputs.graph,
        inputs.scan_report,
        inputs.lens_run,
    )

    assert report.target == sample_name
    assert len(report.posture.lens_scorecards) == 4
    assert len(report.mermaid.splitlines()) <= 200
    indexed = {source.relative for source in inputs.files.all_files}
    reported = {
        finding.file
        for finding in inputs.scan_report.findings
        if finding.file
    }
    assert all(
        path in indexed or path in reported
        for question in report.questions
        for path in question.grounded_files
    )


def test_collect_brief_inputs_honors_lens_subset(tmp_path: Path) -> None:
    root = tmp_path / "subset"
    root.mkdir()
    (root / "app.py").write_text("print('hello')\n", encoding="utf-8")
    config = dataclasses.replace(
        load_config(root),
        cache_enabled=False,
        offline=True,
    )

    inputs = collect_brief_inputs(
        root,
        config=config,
        lens_selection=("ops",),
    )

    assert [card.lens for card in inputs.lens_run.scorecards] == ["ops"]
    assert inputs.scan_report.summary.total == len(inputs.scan_report.findings)


def test_flow_order_and_readability_are_stable_for_plain_objects() -> None:
    inputs = sample_brief_inputs()
    manual = RequestFlow(
        id="flow:manual",
        entry="file:src/client.py",
        exit="file:src/orders.py",
        steps=("file:src/client.py", "file:src/orders.py"),
        method="",
        path="",
        guarded=False,
        risk=None,
        risk_reason="",
        finding_ids=(),
        env_reads=(),
        external_services=(),
        db_tables=(),
    )
    graph = dataclasses.replace(
        inputs.graph,
        flows=(manual, inputs.graph.flows[0]),
    )

    report = build_brief(graph, inputs.scan_report, inputs.lens_run)

    assert [flow.id for flow in report.flows] == [
        "flow:orders",
        "flow:manual",
    ]
    assert isinstance(report, BriefReport)
