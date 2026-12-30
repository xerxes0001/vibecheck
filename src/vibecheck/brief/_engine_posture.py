"""Engineering posture assembly for the deterministic brief."""

from __future__ import annotations

import dataclasses
from typing import Final

from vibecheck.brief._engine_shared import _SEVERITY_ORDER, _unique_redacted
from vibecheck.brief.models import EngineeringPosture
from vibecheck.graph.models import (
    LensScorecard,
    LensStatus,
    RepoGraph,
)
from vibecheck.lenses import LENS_IDS, LensRun
from vibecheck.models import Finding, ScanReport, Severity
from vibecheck.redaction import redact_text

_LENS_TITLES: Final[dict[str, str]] = {
    "architecture": "Architecture",
    "boundaries": "Boundaries",
    "ops": "Operations",
    "reliability": "Reliability",
}


def _ordered_scorecards(
    graph: RepoGraph,
    lens_result: LensRun | None,
) -> tuple[LensScorecard, ...]:
    source = (
        lens_result.scorecards
        if lens_result is not None
        else graph.lens_scorecards
    )
    order = {lens: index for index, lens in enumerate(LENS_IDS)}
    ordered = sorted(
        source,
        key=lambda card: (order.get(card.lens, len(order)), card.lens),
    )
    return tuple(
        dataclasses.replace(
            card,
            lens=redact_text(card.lens),
            title=redact_text(card.title),
            rationale=redact_text(card.rationale),
            top_rules=tuple(redact_text(rule) for rule in card.top_rules),
        )
        for card in ordered
    )


def _engineering_posture(
    graph: RepoGraph,
    scan_report: ScanReport,
    lens_result: LensRun | None,
    findings: tuple[Finding, ...],
) -> EngineeringPosture:
    cards = _ordered_scorecards(graph, lens_result)
    available = {card.lens for card in cards}
    strengths: list[str] = []
    for card in cards:
        if card.status is LensStatus.PASS:
            strengths.append(
                f"{redact_text(card.title)} lens passed with score {card.score}."
            )
    if graph.metrics.cycle_count == 0:
        strengths.append("No dependency cycles were detected.")
    if graph.nodes and not graph.metrics.orphan_node_ids:
        strengths.append("No orphan modules were detected.")
    if not any(
        finding.severity is Severity.FIX_NOW for finding in findings
    ):
        strengths.append("No fix-now findings were reported.")

    gaps: list[str] = []
    for finding in sorted(
        findings,
        key=lambda item: (
            _SEVERITY_ORDER.get(item.severity, 9),
            item.file or "",
            item.line or 0,
            item.id,
        ),
    )[:12]:
        location = redact_text(finding.file or "project")
        gaps.append(
            f"{finding.severity.value} finding: "
            f"{redact_text(finding.title)} ({location})."
        )
    for card in cards:
        if card.status is not LensStatus.PASS:
            gaps.append(
                f"{redact_text(card.title)} lens: "
                f"{redact_text(card.rationale)}"
            )
    for lens in LENS_IDS:
        if lens not in available:
            title = _LENS_TITLES.get(lens, lens)
            gaps.append(
                f"No {title} scorecard was available for this brief."
            )

    next_steps: list[str] = []
    fix_now = [
        finding
        for finding in findings
        if finding.severity is Severity.FIX_NOW
    ]
    for finding in fix_now[:5]:
        location = redact_text(finding.file or "the project")
        next_steps.append(
            f"Fix {redact_text(finding.title)} in {location}."
        )
    for card in cards:
        if card.status is LensStatus.PASS:
            continue
        for rule in card.top_rules[:2]:
            next_steps.append(
                f"Review {redact_text(rule)} from the "
                f"{redact_text(card.title)} lens."
            )
    if not next_steps:
        next_steps.append(
            "Keep the current checks green and re-run the brief after the next change."
        )

    readiness = dataclasses.replace(
        scan_report.readiness,
        label=redact_text(scan_report.readiness.label),
        reasons=_unique_redacted(scan_report.readiness.reasons),
    )
    return EngineeringPosture(
        deploy_readiness=readiness,
        lens_scorecards=cards,
        strengths=_unique_redacted(strengths),
        gaps=_unique_redacted(gaps),
        next_steps=_unique_redacted(next_steps),
    )


__all__ = ["_engineering_posture"]
