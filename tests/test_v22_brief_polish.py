"""Regression coverage for the v2.2.1 deterministic brief polish."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import pytest

from tests.fixtures.brief.builders import sample_brief_inputs
from vibecheck.brief.engine import BriefInputs, build_brief, collect_brief_inputs
from vibecheck.brief.models import BriefReport, StudyTopic
from vibecheck.brief.questions import synthesize_questions
from vibecheck.config import load_config
from vibecheck.export.brief_markdown import render_brief_markdown
from vibecheck.graph.builder import build_graph
from vibecheck.graph.models import Layer, NodeKind
from vibecheck.merge import merge_findings
from vibecheck.models import (
    Confidence,
    Finding,
    FindingCategory,
    Severity,
)
from vibecheck.rules import canonical_rule_id_for
from vibecheck.runners.ruff import _parse_ruff_output

ROOT = Path(__file__).resolve().parent.parent
MESSY_APP = ROOT / "samples" / "messy_app"
TIMEOUT_RULE = "vibecheck.lens.reliability.missing-outbound-timeout"
SWALLOWED_RULE = "vibecheck.quality.swallowed-error"


@pytest.fixture(scope="module")
def messy_inputs() -> BriefInputs:
    config = dataclasses.replace(
        load_config(MESSY_APP),
        cache_enabled=False,
        offline=True,
    )
    return collect_brief_inputs(MESSY_APP, config=config)


@pytest.fixture(scope="module")
def messy_brief(messy_inputs: BriefInputs) -> BriefReport:
    return build_brief(
        messy_inputs.graph,
        messy_inputs.scan_report,
        messy_inputs.lens_run,
        mode="interview",
    )


def _topic_questions(
    report: BriefReport,
    topic: StudyTopic,
) -> tuple:
    return tuple(question for question in report.questions if question.topic is topic)


def test_static_browser_javascript_is_classified_as_client(
    messy_inputs: BriefInputs,
    messy_brief: BriefReport,
) -> None:
    node = next(
        item
        for item in messy_inputs.graph.nodes
        if item.file == "static/app.js"
    )

    assert node.layer is Layer.CLIENT
    assert node.role_summary == "Browser client script"
    tour_step = next(
        step for step in messy_brief.reading_tour if step.file == "static/app.js"
    )
    assert tour_step.layer is Layer.CLIENT


def test_server_side_fetch_modules_keep_logic_and_api_layers(
    tmp_path: Path,
) -> None:
    (tmp_path / "pages" / "api").mkdir(parents=True)
    (tmp_path / "pages" / "api" / "proxy.js").write_text(
        "export default async function handler() {\n"
        "  return fetch('https://example.invalid/proxy');\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "clients").mkdir(parents=True)
    (tmp_path / "src" / "clients" / "orders.js").write_text(
        "export async function loadOrders() {\n"
        "  return fetch('/api/orders');\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "browser-view.js").write_text(
        "document.querySelector('#root');\n",
        encoding="utf-8",
    )

    graph = build_graph(tmp_path)
    nodes = {
        node.file: node
        for node in graph.nodes
        if node.kind in {NodeKind.ENTRYPOINT, NodeKind.SERVICE_MODULE}
        and node.file
    }

    assert nodes["pages/api/proxy.js"].layer is Layer.API
    assert nodes["src/clients/orders.js"].layer is Layer.LOGIC
    assert nodes["src/browser-view.js"].layer is Layer.CLIENT


def test_ui_and_static_assets_under_api_directories_stay_client(
    tmp_path: Path,
) -> None:
    (tmp_path / "src" / "components" / "api").mkdir(parents=True)
    (tmp_path / "src" / "components" / "api" / "RequestForm.tsx").write_text(
        "export function RequestForm() {\n"
        "  return <form />;\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "components" / "api" / "Button.jsx").write_text(
        "export function Button() {\n"
        "  return <button />;\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "static" / "api").mkdir(parents=True)
    (tmp_path / "static" / "api" / "widget.js").write_text(
        "document.querySelector('#widget');\n",
        encoding="utf-8",
    )

    graph = build_graph(tmp_path)
    nodes = {node.file: node for node in graph.nodes if node.file}

    assert nodes["src/components/api/RequestForm.tsx"].layer is Layer.CLIENT
    assert nodes["src/components/api/Button.jsx"].layer is Layer.CLIENT
    assert nodes["static/api/widget.js"].layer is Layer.CLIENT


def test_timeout_question_matches_only_the_untimed_service(
    tmp_path: Path,
) -> None:
    (tmp_path / "app.py").write_text(
        "import requests\n\n"
        "def timed():\n"
        "    return requests.get('https://timed.invalid', timeout=2)\n\n"
        "def untimed():\n"
        "    return requests.post('https://untimed.invalid')\n",
        encoding="utf-8",
    )
    graph = build_graph(tmp_path)
    timeout = Finding(
        tool="vibecheck",
        rule="missing-outbound-timeout",
        canonical_rule_id=TIMEOUT_RULE,
        title="Outbound request has no timeout",
        severity=Severity.FIX_SOON,
        confidence=Confidence.LOW,
        category=FindingCategory.QUALITY,
        file="app.py",
        line=7,
        snippet="the outbound call does not set a timeout.",
        symbol="untimed.invalid",
        plain_explanation="missing timeout",
        what_could_happen="workers can hang",
        fix_prompt="set a timeout",
    )
    scan_report = dataclasses.replace(
        sample_brief_inputs().scan_report,
        findings=(timeout,),
    )

    questions = synthesize_questions(
        graph,
        scan_report,
        None,
        limit=15,
        mode="interview",
    )
    failure = [
        question
        for question in questions
        if question.topic is StudyTopic.FAILURE_MODES
    ]
    timed_question = next(
        question for question in failure if "timed.invalid" in question.question
    )
    untimed_question = next(
        question for question in failure if "untimed.invalid" in question.question
    )

    assert "has no timeout" in untimed_question.question
    assert "has no timeout" not in timed_question.question


def test_failure_questions_use_real_external_services_not_finding_titles(
    messy_brief: BriefReport,
) -> None:
    failure_questions = _topic_questions(
        messy_brief, StudyTopic.FAILURE_MODES
    )

    external_question = next(
        question
        for question in failure_questions
        if "example.invalid" in question.question
    )
    assert "`app.py`" in external_question.question
    assert "example.invalid" in external_question.question
    assert "no timeout" in external_question.question
    assert "Outbound request has no timeout" not in external_question.question


def test_small_app_tradeoffs_do_not_split_virtual_or_root_clusters(
    messy_brief: BriefReport,
) -> None:
    tradeoffs = _topic_questions(messy_brief, StudyTopic.TRADEOFFS)

    assert tradeoffs
    assert not any(
        "deployment unit" in question.question.lower()
        for question in tradeoffs
    )
    assert not any(
        question.question.startswith("Should External services")
        for question in tradeoffs
    )
    assert any(
        "route handlers" in question.question.lower()
        and "outbound http" in question.question.lower()
        for question in tradeoffs
    )


def test_question_subjects_are_deduplicated_and_routes_are_disambiguated(
    messy_brief: BriefReport,
) -> None:
    architecture = _topic_questions(
        messy_brief, StudyTopic.ARCHITECTURE
    )

    module_questions = [
        question
        for question in architecture
        if question.question.startswith("What depends on app.py,")
    ]
    assert len(module_questions) == 1
    assert any(
        "GET /api/items (app.py)" in question.question
        for question in architecture
    )
    assert not any(
        "What depends on app.py" in question.question
        and question.question is not module_questions[0].question
        for question in architecture
    )


def test_data_flow_question_traces_client_route_and_external_service(
    messy_brief: BriefReport,
) -> None:
    flows = _topic_questions(messy_brief, StudyTopic.DATA_FLOW)

    assert flows
    assert "static/app.js → GET /api/items (app.py) → example.invalid" in (
        flows[0].question
    )
    assert "between app.py and app.py" not in flows[0].question


def test_reading_tour_excludes_collapsed_self_file_targets(
    messy_brief: BriefReport,
) -> None:
    step = next(
        item for item in messy_brief.reading_tour if item.file == "app.py"
    )

    assert "app.py" not in step.downstream_targets
    assert "app.py" not in step.upstream_callers


def test_flow_steps_merge_env_reads_and_do_not_duplicate_external_summary(
    messy_brief: BriefReport,
) -> None:
    steps = messy_brief.flows[0].steps

    env_steps = [
        step for step in steps if "environment variable" in step
    ]
    assert len(env_steps) == 1
    assert "API_TOKEN" in env_steps[0]
    assert "DATABASE_URL" in env_steps[0]
    assert not any(
        "depends on external service" in step for step in steps
    )
    assert sum(
        "calls the external service example.invalid" in step
        for step in steps
    ) == 1


def test_security_questions_use_category_specific_templates(
    messy_brief: BriefReport,
) -> None:
    security = _topic_questions(messy_brief, StudyTopic.SECURITY)

    combined = "\n".join(question.question for question in security)
    assert "what input could trigger it" not in combined.lower()
    assert "swallowed" not in combined.lower()
    assert "debug mode" not in combined.lower()
    assert "`try`-`except`-`pass`" not in combined

    secrets = next(
        question for question in security if "credential" in question.question.lower()
    )
    assert "rotate" in secrets.question.lower()
    assert "git history" in secrets.question.lower()
    assert "inject" in secrets.question.lower()

    auth = next(
        question for question in security if "trust boundary" in question.question.lower()
    )
    assert "unauthorized" in auth.question.lower()

    supply = next(
        question for question in security if "hijacking" in question.question.lower()
    )
    assert "slopsquatting" in supply.question.lower()
    assert "lockfile" in supply.question.lower()

    assert all(":" in question.question for question in security)


def test_baas_finding_asks_about_rls_not_generic_input(
    messy_inputs: BriefInputs,
) -> None:
    inputs = sample_brief_inputs()
    baas = dataclasses.replace(
        inputs.scan_report.findings[0],
        tool="vibecheck",
        rule="missing-rls",
        canonical_rule_id="vibecheck.baas.missing-rls",
        title="RLS is disabled on orders",
        category=FindingCategory.BAAS,
        file="src/orders.py",
        snippet="alter table orders disable row level security",
    )
    scan_report = dataclasses.replace(
        inputs.scan_report,
        findings=(baas,),
    )

    questions = synthesize_questions(
        inputs.graph,
        scan_report,
        None,
        limit=15,
        mode="interview",
    )

    security = [
        question
        for question in questions
        if question.topic is StudyTopic.SECURITY
    ]
    assert any(
        "rls enforcement" in question.question.lower()
        and "unauthorized access" in question.question.lower()
        for question in security
    )
    assert not any(
        "what input could trigger it" in question.question.lower()
        for question in security
    )


def test_quality_findings_never_use_security_trust_boundary_templates(
    messy_brief: BriefReport,
) -> None:
    quality_tokens = ("swallowed", "try-except", "debug mode")
    quality_questions = [
        question
        for question in messy_brief.questions
        if any(
            token in question.question.lower().replace("`", "")
            for token in quality_tokens
        )
    ]

    assert quality_questions
    assert all(
        question.topic in {StudyTopic.FAILURE_MODES, StudyTopic.OPERATIONS}
        for question in quality_questions
    )
    assert not any(
        question.topic is StudyTopic.SECURITY
        for question in messy_brief.questions
        if any(
            token in question.model_answer.lower()
            for token in ("swallowed-error", "debug-enabled")
        )
    )


def test_canonical_rule_mapping_collapses_quality_and_timeout_duplicates(
    messy_inputs: BriefInputs,
) -> None:
    assert canonical_rule_id_for("ruff", "S110") == SWALLOWED_RULE
    assert canonical_rule_id_for("bandit", "B113") == TIMEOUT_RULE

    ruff = _parse_ruff_output(
        "/repo",
        json.dumps(
            [
                {
                    "code": "S110",
                    "message": "try-except-pass detected",
                    "filename": "/repo/app.py",
                    "location": {"row": 27},
                }
            ]
        ),
    )[0]
    assert ruff.canonical_rule_id == SWALLOWED_RULE
    assert ruff.severity is Severity.FIX_SOON

    bandit = Finding(
        tool="bandit",
        rule="B113",
        canonical_rule_id="bandit.B113",
        title="Call to requests without timeout",
        severity=Severity.FIX_SOON,
        confidence=Confidence.LOW,
        category=FindingCategory.QUALITY,
        file="app.py",
        line=32,
        snippet='requests.post("https://example.invalid/report")',
        plain_explanation="request without timeout",
        what_could_happen="workers can hang",
        fix_prompt="set a timeout",
    )
    reliability = Finding(
        tool="vibecheck",
        rule="missing-outbound-timeout",
        canonical_rule_id=TIMEOUT_RULE,
        title="Outbound request has no timeout",
        severity=Severity.FIX_SOON,
        confidence=Confidence.LOW,
        category=FindingCategory.QUALITY,
        file="app.py",
        line=32,
        snippet="the outbound call does not set a timeout.",
        symbol="example.invalid",
        plain_explanation="missing timeout",
        what_could_happen="workers can hang",
        fix_prompt="set a timeout",
    )

    merged = merge_findings([bandit, reliability])
    assert len(merged) == 1
    assert merged[0].canonical_rule_id == TIMEOUT_RULE

    canonical_ids = [
        finding.canonical_rule_id
        for finding in messy_inputs.scan_report.findings
    ]
    assert "ruff.S110" not in canonical_ids
    assert "bandit.B113" not in canonical_ids
    assert canonical_ids.count(TIMEOUT_RULE) == 1


def test_readiness_and_env_questions_reference_real_operational_files(
    messy_brief: BriefReport,
) -> None:
    operations = _topic_questions(messy_brief, StudyTopic.OPERATIONS)

    readiness = next(
        question
        for question in operations
        if "READY TO SHIP" in question.question
    )
    assert {
        ".gitignore",
        "app.py",
        "requirements.txt",
    } <= set(readiness.grounded_files)

    environment = next(
        question
        for question in operations
        if "environment contract" in question.question
    )
    assert {
        ".gitignore",
        ".env.example",
        "app.py",
    } <= set(environment.grounded_files)


def test_mermaid_has_clean_labels_and_renders_structural_breaks(
    messy_brief: BriefReport,
) -> None:
    mermaid = messy_brief.mermaid
    markdown = render_brief_markdown(messy_brief)

    assert "app.py&lt;br/>app.py" not in mermaid
    assert "app.py<br/>app.py" not in mermaid
    assert "timeoutnone" not in mermaid
    assert "-requests.post" not in mermaid
    assert "calls example.invalid" in mermaid

    fenced = markdown.split("```mermaid", 1)[1].split("```", 1)[0]
    assert "&lt;br/>" not in fenced
    assert "<br/>" in fenced
    assert "app.py<br/>app.py" not in fenced
