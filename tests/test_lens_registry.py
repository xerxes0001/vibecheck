"""Tests for the production lens registry, rules, and scorecards."""

from __future__ import annotations

from pathlib import Path

import pytest

from vibecheck import rules
from vibecheck.filesystem import FileIndex
from vibecheck.graph.models import (
    GraphNode,
    Layer,
    LensStatus,
    NodeKind,
    RepoGraph,
)
from vibecheck.lenses import (
    LENS_ALL,
    LENS_IDS,
    LENS_RULES,
    LensResult,
    LensRun,
    LensSelectionError,
    apply_lenses,
    get_lens,
    lens_rule_metadata,
    list_lenses,
    parse_lens_selection,
    run_lenses,
    scorecard_for,
)
from vibecheck.models import (
    Confidence,
    Finding,
    FindingCategory,
    Severity,
)


def _finding(severity: Severity, rule: str = "missing-dockerignore") -> Finding:
    return Finding(
        tool="vibecheck",
        rule=rule,
        canonical_rule_id=f"vibecheck.lens.ops.{rule}",
        title="Lens finding",
        severity=severity,
        confidence=Confidence.MEDIUM,
        category=FindingCategory.QUALITY,
        file="ops.txt",
        line=1,
    )


def test_twelve_rules_registered_with_frozen_metadata() -> None:
    expected = {
        "vibecheck.lens.reliability.missing-outbound-timeout": (
            Severity.FIX_SOON,
            Confidence.LOW,
            FindingCategory.QUALITY,
        ),
        "vibecheck.lens.reliability.missing-error-boundary": (
            Severity.FIX_SOON,
            Confidence.MEDIUM,
            FindingCategory.QUALITY,
        ),
        "vibecheck.lens.reliability.missing-healthcheck": (
            Severity.MINOR,
            Confidence.LOW,
            FindingCategory.QUALITY,
        ),
        "vibecheck.lens.boundaries.inconsistent-route-auth": (
            Severity.FIX_SOON,
            Confidence.MEDIUM,
            FindingCategory.AUTH,
        ),
        "vibecheck.lens.boundaries.client-direct-db-import": (
            Severity.FIX_NOW,
            Confidence.HIGH,
            FindingCategory.SECRETS,
        ),
        "vibecheck.lens.boundaries.unbounded-list-query": (
            Severity.FIX_SOON,
            Confidence.LOW,
            FindingCategory.QUALITY,
        ),
        "vibecheck.lens.architecture.circular-dependency": (
            Severity.FIX_SOON,
            Confidence.HIGH,
            FindingCategory.QUALITY,
        ),
        "vibecheck.lens.architecture.god-module": (
            Severity.MINOR,
            Confidence.MEDIUM,
            FindingCategory.QUALITY,
        ),
        "vibecheck.lens.architecture.orphan-module": (
            Severity.MINOR,
            Confidence.MEDIUM,
            FindingCategory.QUALITY,
        ),
        "vibecheck.lens.ops.missing-lockfile": (
            Severity.FIX_SOON,
            Confidence.HIGH,
            FindingCategory.SUPPLY_CHAIN,
        ),
        "vibecheck.lens.ops.unstructured-server-logging": (
            Severity.FIX_SOON,
            Confidence.LOW,
            FindingCategory.QUALITY,
        ),
        "vibecheck.lens.ops.missing-dockerignore": (
            Severity.MINOR,
            Confidence.MEDIUM,
            FindingCategory.QUALITY,
        ),
    }

    assert len(LENS_RULES) == 12
    assert {rule.id for rule in LENS_RULES} == set(expected)
    assert {rule.id for rule in lens_rule_metadata()} == set(expected)
    for rule in LENS_RULES:
        severity, confidence, category = expected[rule.id]
        assert rule.severity is severity
        assert rule.confidence is confidence
        assert rule.category is category
        assert rule.source == "builtin"
        assert rule.default_enabled is True
        assert rule.aliases == ()
        assert rules.get_rule(rule.id) == rule
    assert set(expected).issubset(rules.rule_ids())


def test_lens_specs_have_canonical_order_and_complete_rule_sets() -> None:
    specs = list_lenses()

    assert tuple(spec.id for spec in specs) == LENS_IDS
    assert LENS_IDS == ("architecture", "boundaries", "ops", "reliability")
    assert LENS_ALL == LENS_IDS
    assert all(spec.title and spec.description for spec in specs)
    assert [spec.rule_ids for spec in specs] == [
        (
            "vibecheck.lens.architecture.circular-dependency",
            "vibecheck.lens.architecture.god-module",
            "vibecheck.lens.architecture.orphan-module",
        ),
        (
            "vibecheck.lens.boundaries.inconsistent-route-auth",
            "vibecheck.lens.boundaries.client-direct-db-import",
            "vibecheck.lens.boundaries.unbounded-list-query",
        ),
        (
            "vibecheck.lens.ops.missing-lockfile",
            "vibecheck.lens.ops.unstructured-server-logging",
            "vibecheck.lens.ops.missing-dockerignore",
        ),
        (
            "vibecheck.lens.reliability.missing-outbound-timeout",
            "vibecheck.lens.reliability.missing-error-boundary",
            "vibecheck.lens.reliability.missing-healthcheck",
        ),
    ]
    assert get_lens("ops").id == "ops"
    with pytest.raises(LensSelectionError):
        get_lens("unknown")


def test_parse_lens_selection_handles_commas_repeats_all_and_errors() -> None:
    assert parse_lens_selection(()) == ()
    assert parse_lens_selection(["ops,reliability"]) == ("ops", "reliability")
    assert parse_lens_selection(
        ["reliability", " ops ", "ops", "architecture"]
    ) == ("architecture", "ops", "reliability")
    assert parse_lens_selection(["all"]) == LENS_ALL
    assert parse_lens_selection(["all,ops"]) == LENS_ALL
    with pytest.raises(LensSelectionError):
        parse_lens_selection(["unknown"])
    with pytest.raises(LensSelectionError):
        parse_lens_selection(["ops,,reliability"])


def test_scorecard_formula_statuses_and_top_rules() -> None:
    empty = scorecard_for("ops", ())
    assert empty.status is LensStatus.PASS
    assert empty.score == 100
    assert empty.rationale == "No findings across 3 ops rules."
    assert empty.top_rules == ()

    warn = scorecard_for("ops", (_finding(Severity.FIX_SOON),))
    assert warn.status is LensStatus.WARN
    assert warn.score == 90
    assert warn.finding_count == 1
    assert warn.fix_soon == 1
    assert warn.rationale == "1 finding(s): 0 fix_now, 1 fix_soon, 0 minor."
    assert warn.top_rules == ("vibecheck.lens.ops.missing-dockerignore",)

    needs_work = scorecard_for(
        "ops",
        (
            _finding(Severity.FIX_SOON, "missing-lockfile"),
            _finding(Severity.FIX_SOON, "missing-lockfile"),
            _finding(Severity.FIX_SOON, "unstructured-server-logging"),
        ),
    )
    assert needs_work.status is LensStatus.NEEDS_WORK
    assert needs_work.score == 70
    assert needs_work.top_rules == (
        "vibecheck.lens.ops.missing-lockfile",
        "vibecheck.lens.ops.unstructured-server-logging",
    )

    severe = scorecard_for("ops", (_finding(Severity.FIX_NOW),))
    assert severe.status is LensStatus.NEEDS_WORK
    assert severe.score == 75


def test_run_lenses_and_apply_lenses_are_ordered_and_overlay() -> None:
    graph = RepoGraph(
        nodes=(
            GraphNode(
                id="file:ops.txt",
                kind=NodeKind.SERVICE_MODULE,
                layer=Layer.LOGIC,
                label="ops.txt",
                file="ops.txt",
            ),
        )
    )
    index = FileIndex(root=Path("/repo"))

    empty = run_lenses(graph, selected=(), files=index)
    assert isinstance(empty, LensRun)
    assert empty.findings == ()
    assert empty.results == ()
    assert empty.scorecards == ()

    finding = _finding(Severity.FIX_SOON)
    card = scorecard_for("ops", (finding,))
    manual = LensRun(
        findings=(finding,),
        scorecards=(card,),
        results=(LensResult(lens="ops", findings=(finding,), scorecard=card),),
    )
    updated = apply_lenses(graph, manual)

    assert updated.lens_scorecards == (card,)
    assert updated.nodes[0].finding_ids == (finding.id,)
    assert updated.nodes[0].max_severity is Severity.FIX_SOON
    assert any(
        step.node_id == "file:ops.txt"
        and "fix_soon finding" in step.reasons
        for step in updated.reading_order
    )
