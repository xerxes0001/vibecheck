"""Deterministic, graph-grounded study-question synthesis."""

from __future__ import annotations

import operator
from collections.abc import Sequence

from vibecheck.brief._question_architecture import (
    _architecture_pool,
    _failure_modes_pool,
)
from vibecheck.brief._question_common import (
    _MAX_SYNTHESIZED_QUESTIONS,
    _TOPIC_ORDER,
    _Grounding,
    _make_grounding,
    _normalize_mode,
    _question,
)
from vibecheck.brief._question_flow import _data_flow_pool, _security_pool
from vibecheck.brief._question_operations import _operations_pool
from vibecheck.brief._question_tradeoffs import _tradeoffs_pool
from vibecheck.brief.models import (
    DEFAULT_MAX_QUESTIONS,
    BriefMode,
    StudyDifficulty,
    StudyQuestion,
    StudyTopic,
)
from vibecheck.graph.models import NodeKind, RepoGraph
from vibecheck.lenses.registry import LensRun
from vibecheck.models import ScanReport


def _primary_target_identity(
    question: StudyQuestion,
    grounding: _Grounding,
) -> tuple[str, ...]:
    text = question.question.lower()
    files = question.grounded_files
    primary_file = files[0] if files else ""
    if question.topic is StudyTopic.ARCHITECTURE:
        for route in question.grounded_routes:
            if route.lower() in text:
                return ("route", route, primary_file)
        return ("file", primary_file)
    if question.topic is StudyTopic.FAILURE_MODES:
        matches = [
            node.label.casefold()
            for node in grounding.graph.nodes
            if node.kind is NodeKind.EXTERNAL_SERVICE
            and node.label
            and node.label.casefold() in text
        ]
        if matches:
            return (
                "external",
                max(matches, key=len),
                primary_file,
            )
        return ("failure-file", primary_file)
    if question.topic is StudyTopic.OPERATIONS:
        if "ready to ship" in text:
            return ("readiness",)
        if "environment contract" in text:
            return ("environment",)
        if "deployment reproducible" in text:
            return ("deployment", primary_file)
        if "debug mode" in text:
            return ("debug", primary_file)
    if question.topic is StudyTopic.SECURITY:
        category = "security"
        for token, value in (
            ("credential", "secrets"),
            ("rls enforcement", "baas"),
            ("trust boundary", "auth"),
            ("hijacking", "supply_chain"),
        ):
            if token in text:
                category = value
                break
        return (category, primary_file)
    if question.topic is StudyTopic.TRADEOFFS:
        if "route handlers" in text:
            return ("handler-boundary", primary_file)
        if "browser client" in text:
            return ("client-contract", *files)
        if "deployment unit" in text:
            return ("deployment-seam", *files)
    if question.topic is StudyTopic.DATA_FLOW:
        route = question.grounded_routes[0] if question.grounded_routes else ""
        return ("flow", route or primary_file)
    return (question.topic.value, primary_file, question.question)


def _backfill_questions(
    grounding: _Grounding,
    existing: Sequence[StudyQuestion],
    target: int,
) -> list[StudyQuestion]:
    if len(existing) >= target:
        return []
    ordered_ids = [
        step.node_id
        for step in sorted(
            grounding.graph.reading_order,
            key=lambda step: (step.rank, step.node_id),
        )
    ]
    nodes = [
        grounding.nodes_by_id[node_id]
        for node_id in ordered_ids
        if node_id in grounding.nodes_by_id
        and grounding.nodes_by_id[node_id].file
    ]
    seen_node_ids = {node.id for node in nodes}
    remaining = sorted(
        (
            node
            for node in grounding.graph.nodes
            if node.file and node.id not in seen_node_ids
        ),
        key=lambda item: (item.file, item.id),
    )
    nodes = (nodes + remaining)[:5]
    seen_ids = {item.id for item in existing}
    seen_questions = {item.question for item in existing}
    seen_subjects = {
        _primary_target_identity(item, grounding) for item in existing
    }
    added: list[StudyQuestion] = []
    for node in nodes:
        if len(existing) + len(added) >= target:
            break
        question_text = (
            f"What does {node.file} own, what calls it, and what would break "
            "if it changed?"
        )
        made = _question(
            grounding,
            topic=StudyTopic.ARCHITECTURE,
            difficulty=StudyDifficulty.CORE,
            files=(node.file,),
            routes=grounding.routes_for((node.file,)),
            question=question_text,
            what_it_tests="File-level ownership and change-impact reasoning.",
            model_answer=(
                f"{node.file} is described as {node.role_summary or node.label}. "
                "A good answer names its exported responsibility, callers, and "
                "downstream effects without guessing beyond the graph."
            ),
            honest_gap_note=(
                "This grounding question is present, but the graph lacks enough "
                "topic-specific evidence for a deeper scenario."
            ),
            follow_up="Which caller would fail first if this file's contract changed?",
        )
        subject = (
            _primary_target_identity(made, grounding)
            if made is not None
            else ()
        )
        if (
            made is None
            or made.id in seen_ids
            or made.question in seen_questions
            or subject in seen_subjects
        ):
            continue
        added.append(made)
        seen_ids.add(made.id)
        seen_questions.add(made.question)
        seen_subjects.add(subject)
    return added


def _coerce_limit(limit: object) -> int:
    try:
        if isinstance(limit, bool):
            raise TypeError("limit must be an integer")
        return operator.index(limit)
    except TypeError as exc:
        raise ValueError("limit must be an integer") from exc


def synthesize_questions(
    graph: RepoGraph,
    scan_report: ScanReport,
    lens_result: LensRun | None = None,
    *,
    limit: int = DEFAULT_MAX_QUESTIONS,
    mode: BriefMode | str = BriefMode.OVERVIEW,
) -> tuple[StudyQuestion, ...]:
    """Build deterministic, graph-grounded study questions."""
    numeric_limit = _coerce_limit(limit)
    effective_limit = max(1, min(numeric_limit, _MAX_SYNTHESIZED_QUESTIONS))
    normalized_mode = _normalize_mode(mode)
    if not graph.nodes and not graph.flows:
        return ()

    grounding = _make_grounding(graph, scan_report, lens_result)
    pools: dict[StudyTopic, list[StudyQuestion]] = {
        StudyTopic.DATA_FLOW: _data_flow_pool(grounding),
        StudyTopic.SECURITY: _security_pool(grounding),
        StudyTopic.FAILURE_MODES: _failure_modes_pool(grounding),
        StudyTopic.ARCHITECTURE: _architecture_pool(grounding),
        StudyTopic.OPERATIONS: _operations_pool(grounding),
        StudyTopic.TRADEOFFS: _tradeoffs_pool(grounding),
    }

    questions: list[StudyQuestion] = []
    seen_ids: set[str] = set()
    seen_text: set[str] = set()
    seen_subjects: set[tuple[str, ...]] = set()
    topic_order = _TOPIC_ORDER[normalized_mode]
    round_index = 0
    while len(questions) < effective_limit:
        added_this_round = False
        for topic in topic_order:
            if len(questions) >= effective_limit:
                break
            pool = pools[topic]
            if round_index >= len(pool):
                continue
            candidate = pool[round_index]
            subject = _primary_target_identity(candidate, grounding)
            if (
                candidate.id in seen_ids
                or candidate.question in seen_text
                or subject in seen_subjects
            ):
                continue
            questions.append(candidate)
            seen_ids.add(candidate.id)
            seen_text.add(candidate.question)
            seen_subjects.add(subject)
            added_this_round = True
        if not added_this_round:
            break
        round_index += 1

    backfill_target = min(effective_limit, 10)
    if len(questions) < backfill_target:
        questions.extend(
            _backfill_questions(grounding, questions, backfill_target)
        )
    return tuple(questions[:effective_limit])


__all__ = ["synthesize_questions"]
