from __future__ import annotations

import dataclasses
import importlib
import importlib.util
import sys
import types
from pathlib import Path

from vibecheck.models import Severity


def _install_stub_models() -> None:
    try:
        importlib.import_module("vibecheck.brief.models")
    except ModuleNotFoundError:
        package = types.ModuleType("vibecheck.brief")
        package.__path__ = [str(Path("src/vibecheck/brief").resolve())]
        sys.modules.setdefault("vibecheck.brief", package)
        path = Path("tests/fixtures/brief_ai/stub_models.py").resolve()
        spec = importlib.util.spec_from_file_location("vibecheck.brief.models", path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules["vibecheck.brief.models"] = module
        spec.loader.exec_module(module)


_install_stub_models()

from vibecheck.brief.interactive import DrillResult, run_drill
from vibecheck.brief.models import (
    BriefReport,
    FlowWalkthrough,
    StudyDifficulty,
    StudyQuestion,
    StudyTopic,
)


def _brief() -> BriefReport:
    questions = tuple(
        StudyQuestion(
            id=f"q:det:{index}",
            topic=StudyTopic.SECURITY if index == 1 else StudyTopic.DATA_FLOW,
            difficulty=(
                StudyDifficulty.CORE if index == 1 else StudyDifficulty.DEEP_DIVE
            ),
            grounded_files=(f"src/module_{index}.py",),
            grounded_routes=("GET /api/items",) if index == 1 else (),
            question=f"Question number {index}?",
            what_it_tests=f"It tests concept {index}.",
            model_answer=f"Model answer {index}.",
            honest_gap_note="Evidence is partial." if index == 1 else "",
            follow_up=f"Follow-up {index}?",
        )
        for index in range(1, 4)
    )
    return BriefReport(
        target="sample",
        flows=(
            FlowWalkthrough(
                id="flow-1",
                entry="src/module_1.py",
                exit="src/module_2.py",
                method="GET",
                path="/api/items",
                risk=Severity.FIX_SOON,
            ),
        ),
        questions=questions,
    )


def test_drill_handles_got_it_review_skip_and_quit():
    answers = iter(["my answer", "g", "an answer", "r", "", "s", "again", "r", "last", "q"])
    lines: list[str] = []

    result = run_drill(
        _brief(),
        input_func=lambda _prompt: next(answers),
        output_func=lines.append,
    )

    assert isinstance(result, DrillResult)
    assert result.total == 3
    assert result.asked == 2
    assert result.got_it == 1
    assert result.skipped == 1
    assert result.review_again == 0
    assert result.quit_early is True
    assert result.readiness_score == 50
    assert result.readiness_label == "Keep studying"
    rendered = "\n".join(lines)
    assert "Question 1/3" in rendered
    assert "What it tests: It tests concept 1." in rendered
    assert "Model answer: Model answer 1." in rendered
    assert "Honest gap: Evidence is partial." in rendered
    assert "Follow-up: Follow-up 1?" in rendered
    assert "Readiness: 50/100" in rendered


def test_third_review_selection_is_recorded_before_advancing():
    brief = _brief()
    single = dataclasses.replace(brief, questions=brief.questions[:1])
    answers = iter(["", "r", "", "r", "", "r"])
    lines: list[str] = []

    result = run_drill(
        single,
        input_func=lambda _prompt: next(answers),
        output_func=lines.append,
    )

    assert result.asked == 1
    assert result.review_again == 1
    assert result.quit_early is False
    assert result.readiness_score == 0
    assert result.readiness_label == "Keep studying"


def test_invalid_rating_re_prompts_without_advancing():
    answers = iter(["", "maybe", "g"])
    lines: list[str] = []

    result = run_drill(
        _brief(),
        input_func=lambda _prompt: next(answers),
        output_func=lines.append,
    )

    assert result.got_it == 1
    assert "Please enter g, r, s, or q." in "\n".join(lines)


def test_coaching_failure_falls_back_to_deterministic_feedback():
    answers = iter(["an answer", "g"])
    lines: list[str] = []

    def broken(_question: StudyQuestion, _answer: str) -> tuple[str, ...]:
        raise RuntimeError("provider down")

    result = run_drill(
        _brief(),
        input_func=lambda _prompt: next(answers),
        output_func=lines.append,
        coaching_func=broken,
    )

    assert result.got_it == 1
    rendered = "\n".join(lines)
    assert "AI coaching unavailable; showing deterministic feedback." in rendered
    assert "Model answer: Model answer 1." in rendered


def test_blank_answer_skips_coach_and_three_bullets_are_printed():
    calls: list[tuple[StudyQuestion, str]] = []

    def coach(question: StudyQuestion, answer: str) -> tuple[str, ...]:
        calls.append((question, answer))
        return ("Nailed it.", "Missed auth.", "Sharpen this.")

    blank_answers = iter(["", "g"])
    blank_lines: list[str] = []
    blank_result = run_drill(
        _brief(),
        input_func=lambda _prompt: next(blank_answers),
        output_func=blank_lines.append,
        coaching_func=coach,
    )
    assert blank_result.got_it == 1
    assert calls == []

    answer_answers = iter(["my answer", "g"])
    answer_lines: list[str] = []
    answer_result = run_drill(
        _brief(),
        input_func=lambda _prompt: next(answer_answers),
        output_func=answer_lines.append,
        coaching_func=coach,
    )
    assert answer_result.got_it == 1
    assert calls[0][1] == "my answer"
    rendered = "\n".join(answer_lines)
    assert "Coaching:" in rendered
    assert "- Nailed it." in rendered
    assert "- Missed auth." in rendered
    assert "- Sharpen this." in rendered


def test_input_exhaustion_ends_gracefully_with_scorecard():
    lines: list[str] = []
    exhausted = iter([])

    result = run_drill(
        _brief(),
        input_func=lambda _prompt: next(exhausted),
        output_func=lines.append,
    )

    assert result.quit_early is True
    assert result.asked == 0
    assert result.readiness_score == 0
    assert "Session scorecard" in "\n".join(lines)


def test_perfect_session_reports_interview_ready():
    answers = iter(["answer", "g"] * 3)
    result = run_drill(
        _brief(),
        input_func=lambda _prompt: next(answers),
        output_func=lambda _line: None,
    )

    assert result.total == 3
    assert result.asked == 3
    assert result.got_it == 3
    assert result.readiness_score == 100
    assert result.readiness_label == "Interview ready"
