"""Interactive, session-only interview drill over a deterministic brief."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from vibecheck.brief.models import BriefReport, StudyQuestion
from vibecheck.redaction import redact_text


@dataclass(frozen=True, slots=True, kw_only=True)
class DrillResult:
    """Summary of one interactive study session."""

    total: int = 0
    asked: int = 0
    got_it: int = 0
    review_again: int = 0
    skipped: int = 0
    quit_early: bool = False
    readiness_score: int = 0
    readiness_label: str = ""


def _value(value: object) -> str:
    return str(getattr(value, "value", value))


def _safe(value: object) -> str:
    return redact_text(str(value))


def _prompt(input_func: Callable[[str], str], prompt_text: str) -> str | None:
    try:
        return str(input_func(prompt_text))
    except (EOFError, StopIteration):
        return None


def _ask_question(
    input_func: Callable[[str], str],
    prompt_text: str,
) -> str | None:
    return _prompt(input_func, prompt_text)


def _print_question(
    ordinal: int,
    total: int,
    question: StudyQuestion,
    output_func: Callable[[str], None],
) -> None:
    output_func(f"Question {ordinal}/{total}")
    output_func(f"Topic: {_value(question.topic)} · Difficulty: {_value(question.difficulty)}")
    output_func(_safe(question.question))
    if question.grounded_files:
        output_func("Grounded files: " + ", ".join(_safe(item) for item in question.grounded_files))
    if question.grounded_routes:
        output_func("Grounded routes: " + ", ".join(_safe(item) for item in question.grounded_routes))


def _print_coaching(
    question: StudyQuestion,
    answer: str,
    coaching_func: Callable[[StudyQuestion, str], tuple[str, ...]] | None,
    output_func: Callable[[str], None],
) -> None:
    if not answer or coaching_func is None:
        return
    try:
        bullets = tuple(coaching_func(question, answer))
    except (KeyError, OSError, RuntimeError, TypeError, ValueError):
        output_func("AI coaching unavailable; showing deterministic feedback.")
        return
    if not bullets:
        return
    output_func("Coaching:")
    for bullet in bullets:
        output_func(f"- {_safe(bullet)}")


def _print_reveal(
    question: StudyQuestion,
    output_func: Callable[[str], None],
) -> None:
    output_func(f"What it tests: {_safe(question.what_it_tests)}")
    output_func(f"Model answer: {_safe(question.model_answer)}")
    if question.honest_gap_note:
        output_func(f"Honest gap: {_safe(question.honest_gap_note)}")
    output_func(f"Follow-up: {_safe(question.follow_up)}")


def _scorecard(result: DrillResult) -> DrillResult:
    label = (
        "Interview ready"
        if result.readiness_score >= 80
        else "Almost there"
        if result.readiness_score >= 60
        else "Keep studying"
    )
    return DrillResult(
        total=result.total,
        asked=result.asked,
        got_it=result.got_it,
        review_again=result.review_again,
        skipped=result.skipped,
        quit_early=result.quit_early,
        readiness_score=result.readiness_score,
        readiness_label=label,
    )


def _print_scorecard(
    result: DrillResult,
    output_func: Callable[[str], None],
) -> None:
    output_func("Session scorecard")
    output_func(f"Total: {result.total}")
    output_func(f"Asked: {result.asked}")
    output_func(f"Got it: {result.got_it}")
    output_func(f"Review again: {result.review_again}")
    output_func(f"Skipped: {result.skipped}")
    output_func(
        f"Readiness: {result.readiness_score}/100 ({result.readiness_label})"
    )


def run_drill(
    brief: BriefReport,
    *,
    input_func: Callable[[str], str] = input,
    output_func: Callable[[str], None] = print,
    coaching_func: Callable[[StudyQuestion, str], tuple[str, ...]] | None = None,
) -> DrillResult:
    """Run the scripted drill without touching disk or the target repository."""
    total = len(brief.questions)
    queue: list[tuple[int, StudyQuestion, int]] = [
        (index, question, 0)
        for index, question in enumerate(brief.questions, start=1)
    ]
    asked = 0
    got_it = 0
    review_again = 0
    skipped = 0
    quit_early = False

    while queue:
        ordinal, question, reviews_used = queue.pop(0)
        _print_question(ordinal, total, question, output_func)
        answer = _ask_question(
            input_func,
            "Your answer (blank to skip): ",
        )
        if answer is None:
            quit_early = True
            break
        answer = answer.strip()
        _print_coaching(question, answer, coaching_func, output_func)
        _print_reveal(question, output_func)

        while True:
            choice = _prompt(
                input_func,
                "[g]ot it / [r]eview again / [s]kip / [q]uit: ",
            )
            if choice is None:
                quit_early = True
                break
            normalized = choice.strip().lower()
            if normalized == "g":
                got_it += 1
                asked += 1
                break
            if normalized == "r":
                if reviews_used < 2:
                    queue.append((ordinal, question, reviews_used + 1))
                else:
                    review_again += 1
                    asked += 1
                break
            if normalized == "s":
                skipped += 1
                asked += 1
                break
            if normalized == "q":
                quit_early = True
                break
            output_func("Please enter g, r, s, or q.")
        if quit_early:
            break

    score = round(100 * got_it / max(1, asked))
    result = _scorecard(
        DrillResult(
            total=total,
            asked=asked,
            got_it=got_it,
            review_again=review_again,
            skipped=skipped,
            quit_early=quit_early,
            readiness_score=score,
        )
    )
    _print_scorecard(result, output_func)
    return result


__all__ = ["DrillResult", "run_drill"]
