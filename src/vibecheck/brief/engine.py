"""Deterministic offline study-brief construction from existing VibeCheck data."""

from __future__ import annotations

from types import MappingProxyType

from vibecheck.brief._engine_flows import _flow_walkthroughs
from vibecheck.brief._engine_inputs import BriefInputs, collect_brief_inputs
from vibecheck.brief._engine_overview import _overview
from vibecheck.brief._engine_posture import _engineering_posture
from vibecheck.brief._engine_shared import (
    _merged_findings,
    _unique_redacted,
)
from vibecheck.brief._engine_tour import _reading_tour
from vibecheck.brief.models import (
    BRIEF_SCHEMA_VERSION,
    BRIEF_WARNINGS_MAX,
    DEFAULT_MAX_QUESTIONS,
    MAX_QUESTIONS,
    AIBriefStatus,
    BriefMode,
    BriefReport,
)
from vibecheck.brief.questions import synthesize_questions
from vibecheck.export.mermaid import to_mermaid
from vibecheck.graph.canonical import public_target_label
from vibecheck.graph.models import RepoGraph
from vibecheck.lenses import LensRun
from vibecheck.models import ScanReport
from vibecheck.redaction import redact_text


def _coerce_mode(mode: BriefMode | str) -> BriefMode:
    if isinstance(mode, BriefMode):
        return mode
    try:
        if not isinstance(mode, str):
            raise TypeError("mode must be a BriefMode or string")
        return BriefMode(mode.strip().lower())
    except TypeError as exc:
        raise ValueError("mode must be a BriefMode or string") from exc
    except ValueError as exc:
        raise ValueError(f"invalid brief mode: {mode!r}") from exc


def _warnings(graph: RepoGraph, incomplete: bool) -> tuple[str, ...]:
    warnings = _unique_redacted(
        graph.metrics.warnings,
        limit=BRIEF_WARNINGS_MAX,
    )
    if incomplete and not warnings:
        warnings = (
            "The brief is incomplete because its inputs were incomplete.",
        )
    return warnings


def build_brief(
    graph: RepoGraph,
    scan_report: ScanReport,
    lens_result: LensRun | None,
    *,
    mode: BriefMode | str = BriefMode.OVERVIEW,
    max_questions: int = DEFAULT_MAX_QUESTIONS,
) -> BriefReport:
    """Build a deterministic BriefReport from existing scan and graph inputs."""
    normalized_mode = _coerce_mode(mode)
    if (
        isinstance(max_questions, bool)
        or not isinstance(max_questions, int)
        or not 1 <= max_questions <= MAX_QUESTIONS
    ):
        raise ValueError(
            f"max_questions must be between 1 and {MAX_QUESTIONS}"
        )
    findings = _merged_findings(scan_report, lens_result)
    incomplete = (
        graph.incomplete
        or scan_report.summary.incomplete
        or (
            lens_result is not None
            and any(result.incomplete for result in lens_result.results)
        )
    )
    questions = synthesize_questions(
        graph,
        scan_report,
        lens_result,
        limit=max_questions,
        mode=normalized_mode,
    )
    return BriefReport(
        schema_version=BRIEF_SCHEMA_VERSION,
        generated_at=redact_text(
            graph.generated_at or scan_report.generated_at
        ),
        target=public_target_label(graph.target or scan_report.target),
        mode=normalized_mode,
        ai_enriched=False,
        ai_status=AIBriefStatus(),
        overview=_overview(graph, scan_report, findings),
        flows=_flow_walkthroughs(graph, findings),
        reading_tour=_reading_tour(graph, findings),
        posture=_engineering_posture(
            graph, scan_report, lens_result, findings
        ),
        questions=questions,
        mermaid=to_mermaid(graph, detail="auto"),
        excluded_symbols=(),
        excluded_routes=(),
        ai_sections=MappingProxyType({}),
        warnings=_warnings(graph, incomplete),
        incomplete=incomplete,
    )


__all__ = [
    "BriefInputs",
    "build_brief",
    "collect_brief_inputs",
]
