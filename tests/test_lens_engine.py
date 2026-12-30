"""Tests for lens wiring in the scan engine."""

from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest

from vibecheck.config import ScanOverrides, load_config
from vibecheck.engine import run_scan
from vibecheck.graph.service import build_map_bundle
from vibecheck.lenses import LENS_IDS, LensSelectionError
from vibecheck.models import DeployState, Severity

SECRET = "AKIA" + "1234567890" + "B3VCAB"


def _config(root: Path):
    return dataclasses.replace(load_config(root), cache_enabled=False)


def _two_page_project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    (root / "pages").mkdir(parents=True)
    (root / "pages" / "index.tsx").write_text(
        "export default function Home() { return <main>Home</main>; }\n",
        encoding="utf-8",
    )
    (root / "pages" / "about.tsx").write_text(
        "export default function About() { return <main>About</main>; }\n",
        encoding="utf-8",
    )
    return root


def test_default_scan_has_no_lens_findings_or_readiness_change(tmp_path: Path) -> None:
    root = _two_page_project(tmp_path)

    report = run_scan(root, config=_config(root), checks=[], runners=[])

    assert not any(
        finding.canonical_rule_id.startswith("vibecheck.lens.")
        for finding in report.findings
    )
    assert report.summary.total == 0
    assert report.readiness.state is DeployState.READY_TO_SHIP


def test_lens_findings_are_merged_into_summary_and_readiness(tmp_path: Path) -> None:
    root = _two_page_project(tmp_path)

    report = run_scan(
        root,
        config=_config(root),
        checks=[],
        runners=[],
        lenses=("reliability",),
    )

    lens_findings = [
        finding
        for finding in report.findings
        if finding.canonical_rule_id.startswith("vibecheck.lens.")
    ]
    assert [finding.canonical_rule_id for finding in lens_findings] == [
        "vibecheck.lens.reliability.missing-error-boundary"
    ]
    finding = lens_findings[0]
    assert finding.id == f"vc_{finding.fingerprint[:16]}"
    assert finding.tool == "vibecheck"
    assert finding.rule == "missing-error-boundary"

    assert report.summary.total == len(report.findings)
    assert report.summary.fix_soon == sum(
        item.severity is Severity.FIX_SOON for item in report.findings
    )
    assert report.readiness.fix_soon_count == report.summary.fix_soon
    assert report.readiness.state is DeployState.FIX_BEFORE_LAUNCH


def test_lens_selection_accepts_commas_and_all(tmp_path: Path) -> None:
    root = _two_page_project(tmp_path)

    report = run_scan(
        root,
        config=_config(root),
        checks=[],
        runners=[],
        lenses=("reliability,architecture",),
    )
    reliability = [
        finding
        for finding in report.findings
        if finding.canonical_rule_id
        == "vibecheck.lens.reliability.missing-error-boundary"
    ]
    assert reliability

    all_report = run_scan(
        root,
        config=_config(root),
        checks=[],
        runners=[],
        lenses=("all",),
    )
    assert any(
        finding.canonical_rule_id.startswith("vibecheck.lens.")
        for finding in all_report.findings
    )


def test_invalid_lens_selection_raises_before_scanning(tmp_path: Path) -> None:
    missing = tmp_path / "does-not-exist"

    with pytest.raises(LensSelectionError):
        run_scan(
            missing,
            config=load_config(tmp_path),
            checks=[],
            runners=[],
            lenses=("unknown",),
        )


def test_lens_findings_are_redacted_and_use_canonical_identity(tmp_path: Path) -> None:
    root = tmp_path / "project"
    (root / "src").mkdir(parents=True)
    (root / "src" / "Client.tsx").write_text(
        f'import pg from "pg";\nconst token = "{SECRET}";\n',
        encoding="utf-8",
    )

    report = run_scan(
        root,
        config=_config(root),
        checks=[],
        runners=[],
        lenses=("boundaries",),
    )
    lens_findings = [
        finding
        for finding in report.findings
        if finding.canonical_rule_id.startswith("vibecheck.lens.")
    ]
    assert any(
        finding.canonical_rule_id
        == "vibecheck.lens.boundaries.client-direct-db-import"
        for finding in lens_findings
    )
    for finding in lens_findings:
        assert finding.fingerprint
        assert finding.id == f"vc_{finding.fingerprint[:16]}"
        assert SECRET not in repr(finding)


def _bundle_project(tmp_path: Path) -> Path:
    root = _two_page_project(tmp_path)
    (root / "secrets.py").write_text(
        f'SECRET = "{SECRET}"\n',
        encoding="utf-8",
    )
    return root


def test_bundle_scorecards_honor_disabled_and_overridden_lens_rules(
    tmp_path: Path,
) -> None:
    from vibecheck.config import RuleOverride
    from vibecheck.graph.models import LensStatus

    root = tmp_path / "ops_project"
    root.mkdir()
    (root / "package.json").write_text("{}", encoding="utf-8")
    base = dataclasses.replace(load_config(root), cache_enabled=False)

    disabled = dataclasses.replace(
        base,
        disabled_rules=frozenset(
            {"vibecheck.lens.ops.missing-lockfile"}
        ),
    )
    bundle = build_map_bundle(
        root,
        config=disabled,
        overrides=ScanOverrides(offline=True),
        lens_selection=("ops",),
    )
    assert not any(
        finding.canonical_rule_id
        == "vibecheck.lens.ops.missing-lockfile"
        for finding in bundle.findings
    )
    assert bundle.lens_results[0].findings == ()
    ops_card = next(
        card for card in bundle.graph.lens_scorecards if card.lens == "ops"
    )
    assert ops_card.finding_count == 0
    assert ops_card.score == 100
    assert ops_card.status is LensStatus.PASS

    overridden = dataclasses.replace(
        base,
        rule_overrides={
            "vibecheck.lens.ops.missing-lockfile": RuleOverride(
                severity=Severity.FIX_NOW
            )
        },
    )
    bundle = build_map_bundle(
        root,
        config=overridden,
        overrides=ScanOverrides(offline=True),
        lens_selection=("ops",),
    )
    lens_findings = [
        finding
        for finding in bundle.findings
        if finding.canonical_rule_id
        == "vibecheck.lens.ops.missing-lockfile"
    ]
    assert len(lens_findings) == 1
    assert lens_findings[0].severity is Severity.FIX_NOW
    ops_card = next(
        card for card in bundle.graph.lens_scorecards if card.lens == "ops"
    )
    assert ops_card.finding_count == 1
    assert ops_card.fix_now == 1
    assert ops_card.fix_soon == 0
    assert ops_card.score == 75
    assert ops_card.status is LensStatus.NEEDS_WORK


def test_bundle_recomputes_reading_order_after_lens_overlay(
    tmp_path: Path,
) -> None:
    root = tmp_path / "client_project"
    (root / "src").mkdir(parents=True)
    (root / "package.json").write_text(
        '{"dependencies": {"@supabase/supabase-js": "2.0.0"}}',
        encoding="utf-8",
    )
    (root / "src" / "App.tsx").write_text(
        'import { createClient } from "@supabase/supabase-js";\n'
        'export const client = createClient("https://example.invalid", "key");\n',
        encoding="utf-8",
    )
    config = _config(root)

    baseline = build_map_bundle(
        root,
        config=config,
        overrides=ScanOverrides(offline=True),
        lens_selection=(),
    )
    component = next(
        node for node in baseline.graph.nodes if node.file == "src/App.tsx"
    )
    baseline_step = next(
        step
        for step in baseline.graph.reading_order
        if step.node_id == component.id
    )

    bundle = build_map_bundle(
        root,
        config=config,
        overrides=ScanOverrides(offline=True),
        lens_selection=("boundaries",),
    )
    overlay_node = next(
        node for node in bundle.graph.nodes if node.id == component.id
    )
    step = next(
        step
        for step in bundle.graph.reading_order
        if step.node_id == component.id
    )

    assert overlay_node.max_severity is Severity.FIX_NOW
    assert step.score == baseline_step.score + 40
    assert "fix_now finding" in step.reasons


def test_bundle_overlays_scan_and_lens_findings(tmp_path: Path) -> None:
    root = _bundle_project(tmp_path)

    bundle = build_map_bundle(
        root,
        config=_config(root),
        overrides=ScanOverrides(offline=True),
        lens_selection=("all",),
    )

    assert bundle.graph.schema_version == "2.1"
    assert bundle.detail == "auto"
    assert len(bundle.graph.lens_scorecards) == 4
    assert tuple(result.lens for result in bundle.lens_results) == LENS_IDS
    assert any(
        finding.canonical_rule_id.startswith("vibecheck.lens.")
        for finding in bundle.findings
    )
    assert any(
        not finding.canonical_rule_id.startswith("vibecheck.lens.")
        for finding in bundle.findings
    )
    assert bundle.scan_summary.total == len(bundle.findings)
    assert bundle.scan_summary.fix_soon == sum(
        finding.severity is Severity.FIX_SOON for finding in bundle.findings
    )
    assert bundle.readiness.fix_soon_count == bundle.scan_summary.fix_soon
    secret_node = next(
        node for node in bundle.graph.nodes if node.file == "secrets.py"
    )
    assert secret_node.finding_ids


def test_bundle_without_lenses_overlays_scan_only_and_does_not_write(
    tmp_path: Path,
) -> None:
    root = _bundle_project(tmp_path)
    before_tree = sorted(
        str(path.relative_to(root)) for path in root.rglob("*")
    )
    before_contents = {
        str(path.relative_to(root)): path.read_bytes()
        for path in root.rglob("*")
        if path.is_file()
    }

    bundle = build_map_bundle(
        root,
        config=_config(root),
        overrides=ScanOverrides(offline=True),
        lens_selection=(),
    )

    assert bundle.graph.lens_scorecards == ()
    assert bundle.lens_results == ()
    assert not any(
        finding.canonical_rule_id.startswith("vibecheck.lens.")
        for finding in bundle.findings
    )
    assert bundle.findings
    assert bundle.scan_summary.total == len(bundle.findings)
    secret_node = next(
        node for node in bundle.graph.nodes if node.file == "secrets.py"
    )
    assert secret_node.finding_ids

    after_tree = sorted(
        str(path.relative_to(root)) for path in root.rglob("*")
    )
    after_contents = {
        str(path.relative_to(root)): path.read_bytes()
        for path in root.rglob("*")
        if path.is_file()
    }
    assert after_tree == before_tree
    assert after_contents == before_contents


def test_bundle_rejects_invalid_lens_before_scanning(tmp_path: Path) -> None:
    with pytest.raises(LensSelectionError):
        build_map_bundle(
            tmp_path / "missing",
            config=load_config(tmp_path),
            lens_selection=("unknown",),
        )

