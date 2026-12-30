"""High-level scan, graph, and lens orchestration for map surfaces."""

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
from vibecheck.filesystem import build_file_index
from vibecheck.graph.analytics import compute_analytics
from vibecheck.graph.builder import build_graph
from vibecheck.graph.canonical import public_target_label
from vibecheck.graph.models import RepoGraph
from vibecheck.graph.overlay import apply_findings, apply_lens_scorecards
from vibecheck.ignore import load_ignore_matcher
from vibecheck.lenses import (
    LensResult,
    parse_lens_selection,
    run_lenses,
)
from vibecheck.merge import merge_findings, sort_findings
from vibecheck.models import DeployReadiness, Finding, ScanSummary
from vibecheck.redaction import redact_findings


@dataclass(frozen=True, slots=True, kw_only=True)
class MapBundle:
    graph: RepoGraph
    findings: tuple[Finding, ...] = ()
    lens_results: tuple[LensResult, ...] = ()
    scan_summary: ScanSummary
    readiness: DeployReadiness
    detail: str = "auto"


def build_map_bundle(
    target: Path,
    *,
    config: VibeCheckConfig,
    overrides: ScanOverrides | None = None,
    lens_selection: tuple[str, ...] = ("all",),
) -> MapBundle:
    """Build one scan report, RepoGraph, and selected lens overlay."""
    selected = parse_lens_selection(lens_selection)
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

    graph = build_graph(index, config=effective, findings=report.findings)
    graph = dataclasses.replace(
        graph,
        target=public_target_label(target_path),
    )
    lens_run = run_lenses(
        graph, selected=selected, files=index, config=effective
    )
    lens_findings = redact_findings(lens_run.findings)
    merged = sort_findings(
        merge_findings([*report.findings, *lens_findings])
    )
    incomplete = report.summary.incomplete or any(
        result.incomplete for result in lens_run.results
    )
    graph = apply_findings(graph, merged)
    graph = compute_analytics(graph)
    graph = apply_lens_scorecards(graph, lens_run.scorecards)
    return MapBundle(
        graph=graph,
        findings=tuple(merged),
        lens_results=lens_run.results,
        scan_summary=_build_summary(
            merged, list(report.scanner_statuses), incomplete
        ),
        readiness=_build_readiness(merged, incomplete),
        detail="auto",
    )


__all__ = ["MapBundle", "build_map_bundle"]
