"""Shared grounding and question-construction helpers for brief synthesis."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from dataclasses import dataclass

from vibecheck.brief.models import (
    BriefMode,
    QuestionSource,
    StudyDifficulty,
    StudyQuestion,
    StudyTopic,
)
from vibecheck.graph.models import EdgeKind, GraphNode, NodeKind, RepoGraph
from vibecheck.lenses.registry import LensRun
from vibecheck.models import (
    Finding,
    ScanReport,
    Severity,
    normalize_relative_path,
)
from vibecheck.redaction import redact_text

_MAX_SYNTHESIZED_QUESTIONS = 15
_SEVERITY_RANK = {
    Severity.FIX_NOW: 3,
    Severity.FIX_SOON: 2,
    Severity.MINOR: 1,
}
_DIFFICULTY_SEQUENCE = (
    StudyDifficulty.CORE,
    StudyDifficulty.DEEP_DIVE,
    StudyDifficulty.CURVE_BALL,
)
_TOPIC_ORDER = {
    BriefMode.OVERVIEW: (
        StudyTopic.DATA_FLOW,
        StudyTopic.SECURITY,
        StudyTopic.FAILURE_MODES,
        StudyTopic.ARCHITECTURE,
        StudyTopic.OPERATIONS,
        StudyTopic.TRADEOFFS,
    ),
    BriefMode.INTERVIEW: (
        StudyTopic.ARCHITECTURE,
        StudyTopic.DATA_FLOW,
        StudyTopic.SECURITY,
        StudyTopic.FAILURE_MODES,
        StudyTopic.TRADEOFFS,
        StudyTopic.OPERATIONS,
    ),
    BriefMode.REVIEW: (
        StudyTopic.SECURITY,
        StudyTopic.OPERATIONS,
        StudyTopic.FAILURE_MODES,
        StudyTopic.ARCHITECTURE,
        StudyTopic.DATA_FLOW,
        StudyTopic.TRADEOFFS,
    ),
}


@dataclass(frozen=True, slots=True)
class _Grounding:
    graph: RepoGraph
    scan_report: ScanReport
    lens_result: LensRun | None
    nodes_by_id: dict[str, GraphNode]
    graph_files: frozenset[str]
    routes: frozenset[str]
    routes_by_file: dict[str, frozenset[str]]
    findings: tuple[Finding, ...]

    def files(
        self,
        values: Iterable[str],
        *,
        allow_external: bool = False,
    ) -> tuple[str, ...]:
        grounded: set[str] = set()
        for value in values:
            normalized = normalize_relative_path(value)
            if normalized is None:
                continue
            if allow_external or normalized in self.graph_files:
                grounded.add(redact_text(normalized))
        return tuple(sorted(grounded))

    def routes_for(self, files: Iterable[str]) -> tuple[str, ...]:
        matched: set[str] = set()
        for path in files:
            matched.update(self.routes_by_file.get(path, ()))
        return tuple(sorted(matched))


def _normalize_mode(mode: BriefMode | str) -> BriefMode:
    if isinstance(mode, BriefMode):
        return mode
    if not isinstance(mode, str):
        raise TypeError("mode must be a BriefMode or string")
    return BriefMode(mode.strip().lower())


def _flow_route(flow: object) -> str:
    method = redact_text(str(getattr(flow, "method", "") or "")).strip()
    path = redact_text(str(getattr(flow, "path", "") or "")).strip()
    if not path:
        return ""
    return f"{method} {path}".strip()


def _flow_rank(flow: object) -> tuple[int, str, str, str, str, str]:
    risk = getattr(flow, "risk", None)
    return (
        0 if risk is Severity.FIX_NOW else 1 if risk is Severity.FIX_SOON else 2 if risk is Severity.MINOR else 3,
        str(getattr(flow, "entry", "")),
        str(getattr(flow, "exit", "")),
        str(getattr(flow, "method", "")),
        str(getattr(flow, "path", "")),
        str(getattr(flow, "id", "")),
    )


def _finding_rank(finding: Finding) -> tuple[int, int, str, int, int, str, str]:
    return (
        -_SEVERITY_RANK.get(finding.severity, 0),
        1 if finding.file is None else 0,
        finding.file or "",
        1 if finding.line is None else 0,
        finding.line or 0,
        finding.canonical_rule_id,
        finding.id,
    )


def _merge_findings(
    scan_report: ScanReport, lens_result: LensRun | None
) -> tuple[Finding, ...]:
    by_id: dict[str, Finding] = {}
    lens_findings = lens_result.findings if lens_result is not None else ()
    for finding in (*scan_report.findings, *lens_findings):
        key = finding.id or finding.fingerprint or (
            f"{finding.canonical_rule_id}|{finding.file}|{finding.line}"
        )
        by_id.setdefault(key, finding)
    return tuple(sorted(by_id.values(), key=_finding_rank))


def _routes_by_file(
    graph: RepoGraph,
    nodes_by_id: dict[str, GraphNode],
) -> dict[str, frozenset[str]]:
    associations: dict[str, set[str]] = {}
    for flow in graph.flows:
        route = _flow_route(flow)
        if not route:
            continue
        files: set[str] = set()
        for node_id in (flow.entry, flow.exit, *flow.steps):
            node = nodes_by_id.get(node_id)
            if node is not None and node.file:
                files.add(node.file)
        for file in files:
            associations.setdefault(file, set()).add(route)
    return {
        file: frozenset(routes)
        for file, routes in associations.items()
    }


def _make_grounding(
    graph: RepoGraph,
    scan_report: ScanReport,
    lens_result: LensRun | None,
) -> _Grounding:
    nodes_by_id = {node.id: node for node in graph.nodes}
    graph_files = frozenset(node.file for node in graph.nodes if node.file)
    routes = frozenset(
        route
        for flow in graph.flows
        for route in (_flow_route(flow),)
        if route
    )
    return _Grounding(
        graph=graph,
        scan_report=scan_report,
        lens_result=lens_result,
        nodes_by_id=nodes_by_id,
        graph_files=graph_files,
        routes=routes,
        routes_by_file=_routes_by_file(graph, nodes_by_id),
        findings=_merge_findings(scan_report, lens_result),
    )


def _clip(value: str, limit: int) -> str:
    redacted = redact_text(value).strip()
    if len(redacted) <= limit:
        return redacted
    return redacted[: limit - 1].rstrip() + "…"


def _question_id(
    topic: StudyTopic,
    difficulty: StudyDifficulty,
    question: str,
    files: tuple[str, ...],
    routes: tuple[str, ...],
) -> str:
    payload = "|".join(
        (
            topic.value,
            difficulty.value,
            question,
            ",".join(files),
            ",".join(routes),
        )
    )
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:8]
    return f"q:det:{topic.value}:{digest}"


def _question(
    grounding: _Grounding,
    *,
    topic: StudyTopic,
    difficulty: StudyDifficulty,
    files: Iterable[str],
    routes: Iterable[str],
    question: str,
    what_it_tests: str,
    model_answer: str,
    honest_gap_note: str,
    follow_up: str,
    extra_files: Iterable[str] = (),
) -> StudyQuestion | None:
    grounded_files = tuple(
        sorted(
            {
                *grounding.files(files),
                *grounding.files(extra_files, allow_external=True),
            }
        )
    )
    grounded_routes = tuple(
        sorted(route for route in routes if route in grounding.routes)
    )
    if not grounded_files and not grounded_routes:
        return None
    cleaned_question = _clip(question, 1000)
    cleaned_tests = _clip(what_it_tests, 1000)
    cleaned_answer = _clip(model_answer, 2000)
    cleaned_gap = _clip(honest_gap_note, 1000)
    cleaned_follow_up = _clip(follow_up, 1000)
    if not all(
        (
            cleaned_question,
            cleaned_tests,
            cleaned_answer,
            cleaned_gap,
            cleaned_follow_up,
        )
    ):
        return None
    return StudyQuestion(
        id=_question_id(
            topic,
            difficulty,
            cleaned_question,
            grounded_files,
            grounded_routes,
        ),
        topic=topic,
        difficulty=difficulty,
        grounded_files=grounded_files,
        grounded_routes=grounded_routes,
        question=cleaned_question,
        what_it_tests=cleaned_tests,
        model_answer=cleaned_answer,
        honest_gap_note=cleaned_gap,
        follow_up=cleaned_follow_up,
        source=QuestionSource.DETERMINISTIC,
    )


def _node_label(grounding: _Grounding, node_id: str) -> str:
    node = grounding.nodes_by_id.get(node_id)
    if node is None:
        return _clip(node_id, 120)
    return _clip(_node_subject(grounding, node), 120)


def _route_subject(grounding: _Grounding, node: GraphNode) -> str:
    methods: list[str] = []
    for edge in sorted(
        grounding.graph.edges,
        key=lambda item: (item.file, item.line or 0, item.id),
    ):
        if edge.kind is not EdgeKind.HANDLES_ROUTE or edge.target != node.id:
            continue
        for part in edge.label.replace(",", " ").replace("/", " ").split():
            value = part.strip().upper()
            if value and value not in methods:
                methods.append(value)
    route = " ".join(
        part for part in ("/".join(methods), node.label) if part
    )
    file_name = redact_text(node.file).strip() if node.file else ""
    if file_name and file_name not in route:
        route = f"{route} ({file_name})"
    return _clip(route or file_name or node.id, 120)


def _node_subject(grounding: _Grounding, node: GraphNode) -> str:
    if node.kind is NodeKind.API_ROUTE:
        return _route_subject(grounding, node)
    return _clip(
        redact_text(node.file or node.label or node.id),
        120,
    )


def _node_files(
    grounding: _Grounding, node_ids: Iterable[str]
) -> tuple[str, ...]:
    values = []
    for node_id in node_ids:
        node = grounding.nodes_by_id.get(node_id)
        if node is not None and node.file:
            values.append(node.file)
    return grounding.files(values)


__all__ = [
    "_DIFFICULTY_SEQUENCE",
    "_MAX_SYNTHESIZED_QUESTIONS",
    "_TOPIC_ORDER",
    "_Grounding",
    "_clip",
    "_flow_rank",
    "_flow_route",
    "_make_grounding",
    "_node_files",
    "_node_label",
    "_node_subject",
    "_normalize_mode",
    "_question",
]
