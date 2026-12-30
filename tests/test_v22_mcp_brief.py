"""Tests for the eighth MCP tool, ``vibecheck_brief``."""

from __future__ import annotations

import json
import sys
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).parent / "fixtures" / "v22_brief_html"))

from html_builders import (
    FixtureAIBriefStatus,
    FixtureReadingTourStep,
    FixtureStudyQuestion,
    hostile_brief,
    sample_brief,
)

from vibecheck.brief.models import brief_from_dict
from vibecheck.mcp_tools import (
    call_tool,
    list_tools,
    tools_brief,
)
from vibecheck.models import AIState, model_to_dict


def _target(tmp_path: Path) -> Path:
    target = tmp_path / "repo"
    target.mkdir(exist_ok=True)
    (target / "app.py").write_text("print('ok')\n", encoding="utf-8")
    return target


def _fake_inputs() -> SimpleNamespace:
    return SimpleNamespace(
        graph=SimpleNamespace(),
        scan_report=SimpleNamespace(),
        lens_run=None,
        files=SimpleNamespace(),
    )


def _install_mocks(monkeypatch, *, report=None) -> dict[str, object]:
    calls: dict[str, object] = {}
    chosen = report if report is not None else sample_brief()

    def collect(target, *, config, lens_selection):
        calls["lens"] = lens_selection
        calls["config"] = config
        return _fake_inputs()

    def build(inputs, *, mode, max_questions):
        calls["build"] = (mode, max_questions)
        return chosen

    def enrich(report_obj, **kwargs):
        calls["enrich"] = kwargs
        return report_obj

    monkeypatch.setattr(tools_brief, "_collect_inputs", collect)
    monkeypatch.setattr(tools_brief, "_build_report", build)
    monkeypatch.setattr(tools_brief, "_enrich_report", enrich)
    return calls


def _payload(result: dict) -> dict:
    assert result["isError"] is False, result["content"]
    structured = result["structuredContent"]
    assert json.loads(result["content"][0]["text"]) == structured
    return structured


def test_eight_tool_list_and_brief_schema() -> None:
    tools = list_tools()
    assert [tool["name"] for tool in tools][-1] == "vibecheck_brief"
    assert len(tools) == 8
    brief_tool = tools[-1]
    schema = brief_tool["inputSchema"]
    assert brief_tool["description"]
    assert schema["required"] == ["path"]
    assert schema["additionalProperties"] is False
    properties = schema["properties"]
    assert properties["max_questions"]["default"] == 10
    assert properties["max_questions"]["minimum"] == 1
    assert properties["max_questions"]["maximum"] == 30
    assert properties["mode"]["default"] == "overview"
    assert properties["mode"]["enum"] == ["overview", "interview", "review"]
    assert properties["offline"]["default"] is True
    assert properties["lens"]["default"] is None
    assert properties["lens"]["enum"] == [
        None,
        "reliability",
        "boundaries",
        "architecture",
        "ops",
        "all",
    ]
    assert set(properties) == {"path", "mode", "offline", "max_questions", "lens"}


def test_brief_tool_returns_redacted_schema_22_within_budget(
    tmp_path: Path, monkeypatch
) -> None:
    _install_mocks(monkeypatch, report=hostile_brief())
    target = _target(tmp_path)

    result = call_tool(
        "vibecheck_brief",
        {"path": str(target), "mode": "interview", "max_questions": 10},
    )

    payload = _payload(result)
    assert payload["schema_version"] == "2.2"
    serialized = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    assert len(serialized) <= 32_000
    assert "AKIA1234567890B3VC" not in serialized
    assert "1234567890" not in serialized
    assert "sk-1234567890abcdef1234567890abcdef" not in serialized


def test_brief_tool_offline_true_never_calls_ai(tmp_path: Path, monkeypatch) -> None:
    calls = _install_mocks(monkeypatch)
    monkeypatch.setenv("VIBECHECK_AI_BASE_URL", "https://example.invalid/v1")
    monkeypatch.setenv("VIBECHECK_AI_API_KEY", "test-key")
    monkeypatch.setenv("VIBECHECK_AI_MODEL", "test-model")

    def explode(*args, **kwargs):
        raise AssertionError("AI must not run when offline=true")

    monkeypatch.setattr(tools_brief, "_enrich_report", explode)
    result = call_tool("vibecheck_brief", {"path": str(_target(tmp_path)), "offline": True})

    assert result["isError"] is False
    assert "enrich" not in calls


def test_brief_tool_offline_false_without_env_is_disabled(
    tmp_path: Path, monkeypatch
) -> None:
    _install_mocks(
        monkeypatch,
        report=replace(sample_brief(), ai_status=FixtureAIBriefStatus()),
    )
    for name in (
        "VIBECHECK_AI_BASE_URL",
        "VIBECHECK_AI_API_KEY",
        "VIBECHECK_AI_MODEL",
    ):
        monkeypatch.delenv(name, raising=False)

    result = call_tool(
        "vibecheck_brief",
        {"path": str(_target(tmp_path)), "offline": False},
    )

    payload = _payload(result)
    assert payload["ai_status"]["state"] == "disabled"


def test_brief_tool_offline_false_with_env_enriches(tmp_path: Path, monkeypatch) -> None:
    calls = _install_mocks(monkeypatch)
    monkeypatch.setenv("VIBECHECK_AI_BASE_URL", "https://example.invalid/v1")
    monkeypatch.setenv("VIBECHECK_AI_API_KEY", "test-key")
    monkeypatch.setenv("VIBECHECK_AI_MODEL", "test-model")

    result = call_tool(
        "vibecheck_brief",
        {"path": str(_target(tmp_path)), "offline": False, "mode": "review"},
    )

    assert result["isError"] is False
    assert "enrich" in calls
    assert calls["enrich"]["mode"] == "review"


def test_brief_tool_explicit_lens_subset(tmp_path: Path, monkeypatch) -> None:
    calls = _install_mocks(monkeypatch)

    result = call_tool(
        "vibecheck_brief",
        {"path": str(_target(tmp_path)), "lens": "ops"},
    )

    assert result["isError"] is False
    assert calls["lens"] == ("ops",)


def test_brief_tool_budget_trim_sets_incomplete_and_keeps_valid_schema(
    tmp_path: Path, monkeypatch
) -> None:
    huge_question = FixtureStudyQuestion(
        id="q:huge",
        question="Q" * 12_000,
        what_it_tests="W" * 8_000,
        model_answer="A" * 40_000,
        honest_gap_note="G" * 8_000,
        follow_up="F" * 8_000,
        grounded_files=("src/app.py",),
    )
    report = replace(
        sample_brief(),
        questions=tuple(
            replace(huge_question, id=f"q:{index}") for index in range(30)
        ),
        reading_tour=tuple(
            replace(
                FixtureReadingTourStep(step=index, file=f"src/f{index}.py"),
                why_read_first="Y" * 4_000,
            )
            for index in range(1, 9)
        ),
        mermaid="flowchart LR\n" + ("  n001 --> n002\n" * 2_000),
        warnings=tuple(f"warning {index}" for index in range(25)),
    )
    _install_mocks(monkeypatch, report=report)

    result = call_tool(
        "vibecheck_brief",
        {"path": str(_target(tmp_path)), "max_questions": 30},
    )

    payload = _payload(result)
    serialized = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    assert len(serialized) <= 32_000
    assert payload["schema_version"] == "2.2"
    assert payload["incomplete"] is True
    assert any("trimmed" in warning for warning in payload["warnings"])
    assert len(payload["questions"]) >= 1
    assert len(payload["reading_tour"]) >= 1
    assert len(payload["flows"]) >= 1
    assert len(payload["warnings"]) <= 25


def test_brief_payload_trimmer_caps_every_large_list() -> None:
    entry_bomb = tuple(
        f"entry-{index:04d}-" + ("x" * 60) for index in range(1_500)
    )
    base = sample_brief()
    report = replace(
        base,
        overview=replace(
            base.overview,
            env_contract_summary=entry_bomb,
        ),
        posture=replace(
            base.posture,
            strengths=entry_bomb,
            gaps=entry_bomb,
            next_steps=entry_bomb,
        ),
        questions=(
            replace(
                base.questions[0],
                grounded_files=entry_bomb,
                grounded_routes=entry_bomb,
            ),
        ),
        excluded_symbols=entry_bomb,
        excluded_routes=entry_bomb,
        warnings=entry_bomb,
    )

    trimmed = tools_brief._trim_brief_payload(model_to_dict(report))
    serialized = json.dumps(
        trimmed,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )

    assert len(serialized) <= tools_brief._BRIEF_RESPONSE_BUDGET
    assert trimmed["incomplete"] is True
    parsed = brief_from_dict(trimmed)
    assert parsed.schema_version == "2.2"
    assert len(parsed.overview.env_contract_summary) < 1_500


def test_brief_tool_missing_path_returns_error_envelope(tmp_path: Path) -> None:
    result = call_tool(
        "vibecheck_brief",
        {"path": str(tmp_path / "missing")},
    )
    assert result["isError"] is True
    assert result["content"][0]["type"] == "text"


def test_mcp_enrich_boundary_preserves_runtime_provider_failure(
    monkeypatch,
) -> None:
    report = sample_brief()

    def fail_enrich(*args, **kwargs):
        raise RuntimeError("provider unavailable")

    monkeypatch.setattr(
        "vibecheck.brief.ai_coach.enrich_brief_with_ai",
        fail_enrich,
    )
    result = tools_brief._enrich_report(
        report,
        inputs=_fake_inputs(),
        config=SimpleNamespace(),
        mode="overview",
        max_questions=10,
    )

    assert result.ai_status.state is AIState.FAILED
    assert "provider unavailable" in result.ai_status.reason
