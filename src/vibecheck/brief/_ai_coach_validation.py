"""Strict parsing and RepoGraph/FileIndex grounding for AI coach responses."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from vibecheck.ai import client as ai_client
from vibecheck.brief.models import (
    BRIEF_WARNINGS_MAX,
    DEFAULT_MAX_QUESTIONS,
    BriefMode,
    QuestionSource,
    StudyDifficulty,
    StudyQuestion,
    StudyTopic,
)
from vibecheck.filesystem import FileIndex
from vibecheck.graph.models import NodeKind, RepoGraph
from vibecheck.models import normalize_relative_path
from vibecheck.redaction import redact_text

from ._ai_coach_common import (
    MAX_SECTION_CHARS,
    _bounded_response_text,
    _clean_excluded,
    _coerce_mode,
    _validate_max_questions,
)


@dataclass(frozen=True, slots=True, kw_only=True)
class AIValidationResult:
    """Grounded sections and questions returned by the model."""

    sections: Mapping[str, str] = field(default_factory=dict)
    questions: tuple[StudyQuestion, ...] = ()
    excluded_symbols: tuple[str, ...] = ()
    excluded_routes: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()


def _route_maps(graph: RepoGraph) -> tuple[set[str], set[str]]:
    flow_routes: set[str] = set()
    for flow in graph.flows:
        method = (flow.method or "").strip().upper()
        path = (flow.path or "").strip()
        if method and path:
            flow_routes.add(f"{method} {path}")
    api_paths = {
        node.label.strip()
        for node in graph.nodes
        if node.kind is NodeKind.API_ROUTE and node.label.strip()
    }
    return flow_routes, api_paths


def _validate_file_reference(
    value: object,
    *,
    graph_files: Mapping[str, tuple[str, ...]],
    files: FileIndex,
) -> tuple[str | None, str | None]:
    if not isinstance(value, str):
        return None, None
    raw = value.strip().replace("\\", "/")
    if not raw:
        return None, None
    path_part, marker, symbol = raw.partition("#")
    relative = normalize_relative_path(path_part)
    if relative is None or relative not in graph_files:
        return None, redact_text(raw)
    try:
        files.read(relative)
    except FileNotFoundError:
        return None, redact_text(raw)
    if marker:
        if not symbol or symbol not in graph_files[relative]:
            return None, redact_text(raw)
        valid = f"{relative}#{symbol}"
    else:
        valid = relative
    return redact_text(valid), None


def _validate_route_reference(
    value: object,
    *,
    flow_routes: set[str],
    api_paths: set[str],
) -> tuple[str | None, str | None]:
    if not isinstance(value, str):
        return None, None
    raw = " ".join(value.strip().split())
    if not raw:
        return None, None
    if raw in api_paths:
        return redact_text(raw), None
    parts = raw.split(" ", 1)
    if len(parts) == 2:
        candidate = f"{parts[0].upper()} {parts[1]}"
        if candidate in flow_routes:
            return redact_text(candidate), None
    return None, redact_text(raw)


def validate_ai_references(
    payload: Mapping[str, object],
    *,
    graph: RepoGraph,
    files: FileIndex,
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    """Return valid files, valid routes, excluded symbols, and excluded routes."""
    graph_files: dict[str, list[str]] = {}
    for node in graph.nodes:
        relative = normalize_relative_path(node.file)
        if relative is not None:
            graph_files.setdefault(relative, []).extend(node.exports)
    exports_by_file = {
        path: tuple(dict.fromkeys(symbols)) for path, symbols in graph_files.items()
    }
    flow_routes, api_paths = _route_maps(graph)

    valid_files: set[str] = set()
    excluded_symbols: list[str] = []
    raw_files = payload.get("grounded_files", ())
    if isinstance(raw_files, (list, tuple)):
        for raw in raw_files:
            valid, excluded = _validate_file_reference(
                raw,
                graph_files=exports_by_file,
                files=files,
            )
            if valid is not None:
                valid_files.add(valid)
            elif excluded is not None:
                excluded_symbols.append(excluded)

    valid_routes: set[str] = set()
    excluded_routes: list[str] = []
    raw_routes = payload.get("grounded_routes", ())
    if isinstance(raw_routes, (list, tuple)):
        for raw in raw_routes:
            valid, excluded = _validate_route_reference(
                raw,
                flow_routes=flow_routes,
                api_paths=api_paths,
            )
            if valid is not None:
                valid_routes.add(valid)
            elif excluded is not None:
                excluded_routes.append(excluded)

    return (
        tuple(sorted(valid_files)),
        tuple(sorted(valid_routes)),
        _clean_excluded(excluded_symbols),
        _clean_excluded(excluded_routes),
    )


def _extract_json_object(text: str) -> dict[str, object]:
    if not isinstance(text, str):
        raise ai_client.AIResponseError("AI response must be text")
    raw = text.strip()
    if not raw:
        raise ai_client.AIResponseError("AI response was empty")
    if raw.startswith("```"):
        match = re.fullmatch(r"```json\s*\n?(.*?)\n?```", raw, re.DOTALL | re.IGNORECASE)
        if match is None:
            raise ai_client.AIResponseError("AI response fenced block is malformed")
        raw = match.group(1).strip()
    elif "```" in raw:
        raise ai_client.AIResponseError("AI response must be one JSON object")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        raise ai_client.AIResponseError("AI response was not valid JSON") from None
    if not isinstance(parsed, dict):
        raise ai_client.AIResponseError("AI response must be a JSON object")
    return parsed


def _question_id(
    topic: StudyTopic,
    difficulty: StudyDifficulty,
    question: str,
    files: tuple[str, ...],
    routes: tuple[str, ...],
) -> str:
    payload = "|".join([topic.value, difficulty.value, question, *files, *routes])
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:8]
    return f"q:ai:{digest}"


def _parse_question(
    raw: object,
    *,
    graph: RepoGraph,
    files: FileIndex,
    warnings: list[str],
) -> tuple[StudyQuestion | None, tuple[str, ...], tuple[str, ...]]:
    if not isinstance(raw, Mapping):
        warnings.append("Dropped a malformed AI question.")
        return None, (), ()
    grounded_files, grounded_routes, excluded_symbols, excluded_routes = (
        validate_ai_references(raw, graph=graph, files=files)
    )
    if not grounded_files and not grounded_routes:
        warnings.append("Dropped an AI question with zero grounded references.")
        return None, excluded_symbols, excluded_routes
    try:
        topic = StudyTopic(raw.get("topic"))
        difficulty = StudyDifficulty(raw.get("difficulty"))
    except (TypeError, ValueError):
        warnings.append("Dropped an AI question with an unknown topic or difficulty.")
        return None, excluded_symbols, excluded_routes
    question = _bounded_response_text(raw.get("question"), limit=1_000)
    if not question:
        warnings.append("Dropped an AI question with no question text.")
        return None, excluded_symbols, excluded_routes
    parsed = StudyQuestion(
        id=_question_id(topic, difficulty, question, grounded_files, grounded_routes),
        topic=topic,
        difficulty=difficulty,
        grounded_files=grounded_files,
        grounded_routes=grounded_routes,
        question=question,
        what_it_tests=_bounded_response_text(raw.get("what_it_tests"), limit=1_000),
        model_answer=_bounded_response_text(raw.get("model_answer"), limit=2_000),
        honest_gap_note=_bounded_response_text(raw.get("honest_gap_note"), limit=1_000),
        follow_up=_bounded_response_text(raw.get("follow_up"), limit=1_000),
        source=QuestionSource.AI,
    )
    return parsed, excluded_symbols, excluded_routes


def parse_ai_coach_response(
    text: str,
    *,
    graph: RepoGraph,
    files: FileIndex,
    mode: BriefMode | str = BriefMode.OVERVIEW,
    max_questions: int = DEFAULT_MAX_QUESTIONS,
) -> AIValidationResult:
    """Parse one strict AI response and retain only grounded questions."""
    _coerce_mode(mode)
    limit = _validate_max_questions(max_questions)
    payload = _extract_json_object(text)
    raw_sections = payload.get("sections", {})
    if not isinstance(raw_sections, Mapping):
        raise ai_client.AIResponseError("AI response sections must be an object")
    raw_questions = payload.get("questions", [])
    if not isinstance(raw_questions, list):
        raise ai_client.AIResponseError("AI response questions must be an array")

    sections: dict[str, str] = {}
    for key in ("overview", "interview", "review"):
        value = raw_sections.get(key)
        if isinstance(value, str) and value.strip():
            sections[key] = redact_text(value.strip())[:MAX_SECTION_CHARS]

    warnings: list[str] = []
    questions: list[StudyQuestion] = []
    excluded_symbols: list[str] = []
    excluded_routes: list[str] = []
    for raw in raw_questions:
        question, dropped_symbols, dropped_routes = _parse_question(
            raw,
            graph=graph,
            files=files,
            warnings=warnings,
        )
        excluded_symbols.extend(dropped_symbols)
        excluded_routes.extend(dropped_routes)
        if question is not None and len(questions) < limit:
            questions.append(question)
        elif question is not None:
            warnings.append("Dropped an AI question beyond the question limit.")

    cleaned_symbols = _clean_excluded(excluded_symbols)
    cleaned_routes = _clean_excluded(excluded_routes)
    if cleaned_symbols:
        warnings.append(
            f"Dropped {len(cleaned_symbols)} ungrounded file/symbol reference(s)."
        )
    if cleaned_routes:
        warnings.append(
            f"Dropped {len(cleaned_routes)} ungrounded route reference(s)."
        )
    return AIValidationResult(
        sections=MappingProxyType(sections),
        questions=tuple(questions),
        excluded_symbols=cleaned_symbols,
        excluded_routes=cleaned_routes,
        warnings=tuple(dict.fromkeys(warnings))[:BRIEF_WARNINGS_MAX],
    )
