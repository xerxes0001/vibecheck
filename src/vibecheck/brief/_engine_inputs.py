"""Input collection for the deterministic study brief."""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass
from pathlib import Path

from vibecheck.config import ScanOverrides, VibeCheckConfig
from vibecheck.engine import (
    _apply_overrides,
    _build_readiness,
    _build_summary,
    run_scan,
)
from vibecheck.filesystem import FileIndex, build_file_index
from vibecheck.graph.analytics import compute_analytics
from vibecheck.graph.builder import build_graph
from vibecheck.graph.canonical import public_target_label
from vibecheck.graph.models import RepoGraph
from vibecheck.graph.overlay import apply_findings, apply_lens_scorecards
from vibecheck.ignore import load_ignore_matcher
from vibecheck.lenses import (
    LensRun,
    parse_lens_selection,
    run_lenses,
)
from vibecheck.merge import merge_findings, sort_findings
from vibecheck.models import ScanReport
from vibecheck.redaction import redact_findings


@dataclass(frozen=True, slots=True, kw_only=True)
class BriefInputs:
    graph: RepoGraph
    scan_report: ScanReport
    lens_run: LensRun
    files: FileIndex


def collect_brief_inputs(
    target: Path,
    *,
    config: VibeCheckConfig,
    overrides: ScanOverrides | None = None,
    lens_selection: tuple[str, ...] = ("all",),
) -> BriefInputs:
    """Collect existing scan, graph, and lens outputs without parsing source."""
    target_path = Path(target)
    report = run_scan(target_path, config=config, overrides=overrides)
    effective = _apply_overrides(config, overrides)
    config_root = target_path if target_path.is_dir() else target_path.parent
    file_target = None if target_path.is_dir() else target_path.name
    matcher = load_ignore_matcher(
        config_root, effective, file_target=file_target
    )
    index = build_file_index(
        target_path, config=effective, matcher=matcher
    )
    graph = build_graph(
        index, config=effective, findings=report.findings
    )
    graph = dataclasses.replace(
        graph,
        target=public_target_label(graph.target or report.target),
    )
    selection = lens_selection or ("all",)
    selected = parse_lens_selection(selection)
    lens_run = run_lenses(
        graph,
        selected=selected,
        files=index,
        config=effective,
    )
    lens_findings = redact_findings(lens_run.findings)
    merged = sort_findings(
        merge_findings([*report.findings, *lens_findings])
    )
    incomplete = (
        report.summary.incomplete
        or index.incomplete
        or any(result.incomplete for result in lens_run.results)
    )
    report = dataclasses.replace(
        report,
        target=public_target_label(report.target),
        findings=tuple(merged),
        summary=_build_summary(
            merged, list(report.scanner_statuses), incomplete
        ),
        readiness=_build_readiness(merged, incomplete),
    )
    graph = apply_findings(graph, merged)
    graph = compute_analytics(graph)
    graph = apply_lens_scorecards(graph, lens_run.scorecards)
    return BriefInputs(
        graph=graph,
        scan_report=report,
        lens_run=lens_run,
        files=index,
    )


__all__ = ["BriefInputs", "collect_brief_inputs"]
