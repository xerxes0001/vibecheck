"""Registry, selection parsing, and scorecards for production lenses."""

from __future__ import annotations

import dataclasses
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass

from vibecheck.config import VibeCheckConfig, apply_rule_config
from vibecheck.filesystem import FileIndex
from vibecheck.graph.analytics import compute_analytics
from vibecheck.graph.models import LensScorecard, LensStatus, RepoGraph
from vibecheck.graph.overlay import apply_findings, apply_lens_scorecards
from vibecheck.models import Finding, RuleMetadata, Severity
from vibecheck.rules import LENS_RULES, get_rule

LENS_IDS: tuple[str, ...] = ("architecture", "boundaries", "ops", "reliability")
LENS_ALL: tuple[str, ...] = LENS_IDS


class LensSelectionError(ValueError):
    """Raised when a requested lens is unknown or malformed."""


@dataclass(frozen=True, slots=True, kw_only=True)
class LensSpec:
    id: str
    title: str
    description: str
    rule_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True, kw_only=True)
class LensResult:
    lens: str
    findings: tuple[Finding, ...] = ()
    scorecard: LensScorecard
    incomplete: bool = False


@dataclass(frozen=True, slots=True, kw_only=True)
class LensRun:
    findings: tuple[Finding, ...] = ()
    scorecards: tuple[LensScorecard, ...] = ()
    results: tuple[LensResult, ...] = ()


_SPECS: dict[str, LensSpec] = {
    "architecture": LensSpec(
        id="architecture",
        title="Architecture",
        description="Checks module coupling, cycles, oversized modules, and dead code.",
        rule_ids=(
            "vibecheck.lens.architecture.circular-dependency",
            "vibecheck.lens.architecture.god-module",
            "vibecheck.lens.architecture.orphan-module",
        ),
    ),
    "boundaries": LensSpec(
        id="boundaries",
        title="Boundaries",
        description="Checks trust boundaries between clients, routes, and data.",
        rule_ids=(
            "vibecheck.lens.boundaries.inconsistent-route-auth",
            "vibecheck.lens.boundaries.client-direct-db-import",
            "vibecheck.lens.boundaries.unbounded-list-query",
        ),
    ),
    "ops": LensSpec(
        id="ops",
        title="Operations",
        description="Checks deploy hygiene, reproducible installs, and server logging.",
        rule_ids=(
            "vibecheck.lens.ops.missing-lockfile",
            "vibecheck.lens.ops.unstructured-server-logging",
            "vibecheck.lens.ops.missing-dockerignore",
        ),
    ),
    "reliability": LensSpec(
        id="reliability",
        title="Reliability",
        description="Checks timeouts, client recovery boundaries, and health reporting.",
        rule_ids=(
            "vibecheck.lens.reliability.missing-outbound-timeout",
            "vibecheck.lens.reliability.missing-error-boundary",
            "vibecheck.lens.reliability.missing-healthcheck",
        ),
    ),
}


def list_lenses() -> tuple[LensSpec, ...]:
    """Return every lens in canonical order."""
    return tuple(_SPECS[lens] for lens in LENS_IDS)


def get_lens(lens: str) -> LensSpec:
    """Return one lens specification by ID."""
    normalized = lens.strip().lower()
    spec = _SPECS.get(normalized)
    if spec is None:
        raise LensSelectionError(f"unknown lens: {lens!r}")
    return spec


def lens_rule_metadata() -> tuple[RuleMetadata, ...]:
    """Return the registered rule metadata for every lens."""
    return LENS_RULES


def parse_lens_selection(values: Sequence[str]) -> tuple[str, ...]:
    """Parse repeatable/comma-separated lens names into canonical order."""
    selected: set[str] = set()
    for value in values:
        if not isinstance(value, str):
            raise LensSelectionError("lens selection entries must be strings")
        for raw_part in value.split(","):
            part = raw_part.strip().lower()
            if not part:
                raise LensSelectionError("lens selection contains an empty name")
            if part == "all":
                selected.update(LENS_IDS)
                continue
            if part not in _SPECS:
                raise LensSelectionError(f"unknown lens: {raw_part.strip()!r}")
            selected.add(part)
    return tuple(lens for lens in LENS_IDS if lens in selected)


def scorecard_for(lens: str, findings: Sequence[Finding]) -> LensScorecard:
    """Build a deterministic scorecard for one lens and its findings."""
    spec = get_lens(lens)
    fix_now = sum(1 for item in findings if item.severity is Severity.FIX_NOW)
    fix_soon = sum(1 for item in findings if item.severity is Severity.FIX_SOON)
    minor = sum(1 for item in findings if item.severity is Severity.MINOR)
    total = len(findings)
    score = max(0, 100 - 25 * fix_now - 10 * fix_soon - 3 * minor)
    if total == 0:
        status = LensStatus.PASS
        rationale = f"No findings across {len(spec.rule_ids)} {spec.id} rules."
    else:
        status = (
            LensStatus.WARN
            if fix_now == 0 and score >= 80
            else LensStatus.NEEDS_WORK
        )
        rationale = (
            f"{total} finding(s): {fix_now} fix_now, "
            f"{fix_soon} fix_soon, {minor} minor."
        )
    rule_counts = Counter(
        item.canonical_rule_id or item.rule for item in findings
    )
    top_rules = tuple(
        rule_id
        for rule_id, _count in sorted(
            rule_counts.items(), key=lambda pair: (-pair[1], pair[0])
        )[:3]
    )
    return LensScorecard(
        lens=spec.id,
        title=spec.title,
        status=status,
        score=score,
        finding_count=total,
        fix_now=fix_now,
        fix_soon=fix_soon,
        minor=minor,
        rationale=rationale,
        top_rules=top_rules,
    )


def lens_finding(
    *,
    lens: str,
    rule: str,
    file: str | None,
    line: int | None,
    problem: str,
    symbol: str | None = None,
    snippet: str = "",
) -> Finding:
    """Create one canonical lens finding from registered rule metadata."""
    canonical = f"vibecheck.lens.{lens}.{rule}"
    metadata = get_rule(canonical)
    location_line = line if line is not None and line >= 1 else 1
    location_file = file or "<project>"
    return Finding(
        tool="vibecheck",
        rule=rule,
        canonical_rule_id=canonical,
        title=metadata.title,
        severity=metadata.severity,
        confidence=metadata.confidence,
        category=metadata.category,
        file=file,
        line=line,
        snippet=snippet or problem,
        symbol=symbol,
        plain_explanation=metadata.description,
        what_could_happen=metadata.what_could_happen,
        fix_prompt=(
            f"In {location_file}:{location_line}, {problem} Fix only this issue, "
            "do not change other behaviour, then tell me in simple words what "
            "you changed and how I can test it."
        ),
    )


def _ordered_findings(findings: Sequence[Finding]) -> tuple[Finding, ...]:
    return tuple(
        sorted(
            findings,
            key=lambda item: (
                item.file or "",
                item.line or 0,
                item.canonical_rule_id,
                item.id,
            ),
        )
    )


def run_lenses(
    graph: RepoGraph,
    *,
    selected: tuple[str, ...] = LENS_ALL,
    files: FileIndex | None = None,
    config: VibeCheckConfig | None = None,
) -> LensRun:
    """Evaluate selected lenses over one graph and immutable file snapshot."""
    selected_ids = parse_lens_selection(selected)
    if not selected_ids:
        return LensRun()

    from vibecheck.lenses import architecture, boundaries, ops, reliability

    evaluators = {
        "architecture": architecture.evaluate,
        "boundaries": boundaries.evaluate,
        "ops": ops.evaluate,
        "reliability": reliability.evaluate,
    }
    results: list[LensResult] = []
    all_findings: list[Finding] = []
    for lens in selected_ids:
        findings = _ordered_findings(evaluators[lens](graph, files=files))
        if config is not None:
            findings = _ordered_findings(apply_rule_config(findings, config))
        card = scorecard_for(lens, findings)
        if files is None and not findings:
            card = dataclasses.replace(
                card,
                rationale=f"{card.rationale} (source snapshot unavailable)",
            )
        results.append(
            LensResult(
                lens=lens,
                findings=findings,
                scorecard=card,
                incomplete=files is None or graph.incomplete or graph.metrics.incomplete,
            )
        )
        all_findings.extend(findings)
    return LensRun(
        findings=_ordered_findings(all_findings),
        scorecards=tuple(result.scorecard for result in results),
        results=tuple(results),
    )


def apply_lenses(graph: RepoGraph, run: LensRun) -> RepoGraph:
    """Overlay lens findings and scorecards onto a graph."""
    updated = apply_findings(graph, run.findings)
    updated = compute_analytics(updated)
    return apply_lens_scorecards(updated, run.scorecards)


__all__ = [
    "LENS_ALL",
    "LENS_IDS",
    "LENS_RULES",
    "LensResult",
    "LensRun",
    "LensSelectionError",
    "LensSpec",
    "apply_lenses",
    "get_lens",
    "lens_rule_metadata",
    "list_lenses",
    "parse_lens_selection",
    "run_lenses",
    "scorecard_for",
]
