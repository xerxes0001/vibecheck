"""Regression tests for Wave 1 review findings."""

from __future__ import annotations

import re
from pathlib import Path

from click.testing import CliRunner

from vibecheck.cli import main
from vibecheck.export.mermaid import to_mermaid
from vibecheck.graph.models import (
    ClusterKind,
    ClusterSummary,
    Confidence,
    EdgeKind,
    GraphEdge,
    GraphNode,
    Layer,
    NodeKind,
    RepoGraph,
)


def test_exit_code_seam_is_resolved_at_call_time(tmp_path: Path, monkeypatch) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.py").write_text("value = 1\n", encoding="utf-8")
    baseline = tmp_path / "baseline.json"
    baseline.write_text("[]", encoding="utf-8")
    monkeypatch.setattr("vibecheck.cli._exit_code_for", lambda _report, _fail_on: 99)

    scan = CliRunner().invoke(
        main,
        ["scan", str(project), "--offline", "--fail-on", "none"],
    )
    verify = CliRunner().invoke(
        main,
        [
            "verify",
            str(project),
            "--against",
            str(baseline),
            "--offline",
            "--fail-on",
            "none",
        ],
    )

    assert scan.exit_code == 99
    assert verify.exit_code == 99


def test_low_budget_clustered_mermaid_only_references_defined_clusters() -> None:
    nodes = tuple(
        GraphNode(
            id=f"file:{index}.py",
            kind=NodeKind.SERVICE_MODULE,
            layer=Layer.LOGIC,
            label=f"app {index}",
            file=f"app{index}.py",
        )
        for index in range(3)
    )
    graph = RepoGraph(
        nodes=nodes,
        edges=(
            GraphEdge(
                id="e:0",
                source=nodes[0].id,
                target=nodes[1].id,
                kind=EdgeKind.IMPORTS,
                confidence=Confidence.HIGH,
            ),
            GraphEdge(
                id="e:1",
                source=nodes[0].id,
                target=nodes[2].id,
                kind=EdgeKind.IMPORTS,
                confidence=Confidence.HIGH,
            ),
        ),
        clusters=tuple(
            ClusterSummary(
                id=f"cluster:{index}",
                label=f"Cluster {index}",
                kind=ClusterKind.DIRECTORY,
                node_count=1,
                file_count=1,
                members=(nodes[index].id,),
            )
            for index in range(3)
        ),
    )

    output = to_mermaid(graph, detail="clustered", max_lines=10)

    defined = set(re.findall(r"^(c\d{3})\[", output, flags=re.MULTILINE))
    edges = re.findall(
        r"^(c\d{3}) -->\|.*?\|\s+(c\d{3})$",
        output,
        flags=re.MULTILINE,
    )
    referenced = {endpoint for pair in edges for endpoint in pair}
    assert referenced <= defined
    assert "c002" not in output


def test_private_split_modules_have_no_dead_duplicate_definitions() -> None:
    from vibecheck import _diff_git, _doctor_probes

    assert not hasattr(_doctor_probes, "_probe_version")
    assert not hasattr(_diff_git, "MAX_DIFF_BYTES")
    assert not hasattr(_diff_git, "MAX_SOURCE_BYTES")
    assert not hasattr(_diff_git, "MAX_UNTRACKED_FILES")
    assert not hasattr(_diff_git, "MAX_UNTRACKED_BYTES")
    assert not hasattr(_diff_git, "_HUNK_HEADER")
    assert not hasattr(_diff_git, "_GIT_ESCAPE_BYTES")
