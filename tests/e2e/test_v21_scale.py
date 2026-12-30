"""Scale, cap, deterministic-output, and clean-sample precision checks for v2.1."""

from __future__ import annotations

import dataclasses
import re
import runpy
import time
from pathlib import Path

import pytest

from vibecheck.config import load_config
from vibecheck.export.mermaid import to_mermaid
from vibecheck.graph.models import repo_graph_to_dict
from vibecheck.graph.service import build_map_bundle
from vibecheck.report.map_html import render_map_html

REPO_ROOT = Path(__file__).resolve().parents[2]
GENERATOR = (
    REPO_ROOT
    / "tests"
    / "fixtures"
    / "integration_v21"
    / "scale"
    / "generate.py"
)
CLEAN_SAMPLE = REPO_ROOT / "samples" / "clean_react_vite_ts"


def _offline_config(root: Path):
    return dataclasses.replace(
        load_config(root),
        offline=True,
        fail_on=None,
        cache_enabled=False,
    )


@pytest.fixture(scope="module")
def scale_project(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("v21-scale")
    generator = runpy.run_path(str(GENERATOR))
    return generator["generate_scale_repo"](root)


def test_clustered_scale_runtime_caps_and_determinism(scale_project: Path) -> None:
    config = _offline_config(scale_project)
    started = time.perf_counter()
    bundle = build_map_bundle(
        scale_project,
        config=config,
        lens_selection=("all",),
    )
    elapsed = time.perf_counter() - started

    assert elapsed < 15.0
    assert len(bundle.graph.nodes) > 500
    assert bundle.graph.metrics.cluster_count <= 40
    assert bundle.graph.metrics.edge_count > 0

    html = render_map_html(
        bundle.graph,
        findings=bundle.findings,
        detail="auto",
    )
    assert 'data-detail="auto"' in html
    assert 'data-detail-effective="clustered"' in html
    assert 'data-truncated="true"' in html
    assert len(re.findall(r'class="vc-node"', html)) <= 250

    mermaid = to_mermaid(bundle.graph)
    assert len(re.findall(r'^\s*n\d{3}\["', mermaid, re.MULTILINE)) <= 120
    assert len(mermaid.splitlines()) < 500
    assert "%% nodes omitted:" in mermaid

    second = build_map_bundle(
        scale_project,
        config=config,
        lens_selection=("all",),
    )
    assert repo_graph_to_dict(
        dataclasses.replace(bundle.graph, generated_at="")
    ) == repo_graph_to_dict(dataclasses.replace(second.graph, generated_at=""))
    assert bundle.graph.incomplete is False


def test_file_limit_marks_graph_incomplete(tmp_path: Path) -> None:
    project = tmp_path / "capped"
    project.mkdir()
    for index in range(8):
        (project / f"module_{index}.py").write_text(
            f"def value_{index}():\n    return {index}\n",
            encoding="utf-8",
        )
    config = dataclasses.replace(
        _offline_config(project),
        max_files=3,
    )

    bundle = build_map_bundle(
        project,
        config=config,
        lens_selection=("architecture",),
    )

    assert bundle.graph.incomplete is True
    assert bundle.graph.metrics.incomplete is True
    assert len(bundle.graph.nodes) <= 3


def test_clean_sample_offline_map_has_no_orphan_false_positive() -> None:
    bundle = build_map_bundle(
        CLEAN_SAMPLE,
        config=_offline_config(CLEAN_SAMPLE),
        lens_selection=("all",),
    )

    assert bundle.graph.schema_version == "2.1"
    assert len(bundle.graph.nodes) > 0
    assert len(bundle.graph.edges) > 0
    assert 5 <= len(bundle.graph.reading_order) <= 8
    assert len(bundle.graph.lens_scorecards) == 4
    assert bundle.graph.metrics.orphan_node_ids == ()
    assert not any(
        finding.canonical_rule_id
        == "vibecheck.lens.architecture.orphan-module"
        for finding in bundle.findings
    )
