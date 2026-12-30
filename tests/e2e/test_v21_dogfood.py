"""Release dogfood checks for v2.1 scan and self-architecture map."""

from __future__ import annotations

import json
from pathlib import Path


def test_dogfood_scan_has_no_release_blockers(run_cli, repo_root: Path) -> None:
    result = run_cli(
        "scan",
        repo_root,
        "--offline",
        "--fail-on",
        "none",
        "--json",
        "-",
        cwd=repo_root,
    )
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["schema_version"] == "2.0"
    assert report["summary"]["fix_now"] == 0
    assert report["summary"]["fix_soon"] == 0


def test_dogfood_self_map_is_resolved_and_explainable(
    run_cli, repo_root: Path, tmp_path: Path
) -> None:
    graph_path = tmp_path / "vc-self-map.json"
    result = run_cli(
        "map",
        ".",
        "--offline",
        "--lens",
        "all",
        "--json",
        graph_path,
        cwd=repo_root,
    )
    assert result.returncode == 0, result.stderr
    graph = json.loads(graph_path.read_text(encoding="utf-8"))

    assert graph["schema_version"] == "2.1"
    assert graph["metrics"]["node_count"] == len(graph["nodes"])
    assert len(graph["nodes"]) > 80
    assert graph["metrics"]["edge_count"] > 150
    assert graph["metrics"]["cycle_count"] == 0
    assert graph["metrics"]["cycles"] == []

    orphan_ids = set(graph["metrics"]["orphan_node_ids"])
    assert "file:src/vibecheck/graph/builder.py" not in orphan_ids
    assert "file:src/vibecheck/mcp_tools.py" not in orphan_ids

    assert 5 <= len(graph["reading_order"]) <= 8
    assert all(step["reasons"] for step in graph["reading_order"])
    assert len({step["rank"] for step in graph["reading_order"]}) == len(
        graph["reading_order"]
    )

    scorecards = {item["lens"]: item for item in graph["lens_scorecards"]}
    assert set(scorecards) == {
        "architecture",
        "boundaries",
        "ops",
        "reliability",
    }
    assert all(item["rationale"] for item in scorecards.values())
    assert "vibecheck.lens.architecture.circular-dependency" not in scorecards[
        "architecture"
    ]["top_rules"]
    assert "vibecheck.lens.architecture.orphan-module" not in scorecards[
        "architecture"
    ]["top_rules"]
