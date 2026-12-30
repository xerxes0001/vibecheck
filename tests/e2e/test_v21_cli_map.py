"""End-to-end v2.1 CLI integration for map, Mermaid, HTML, and scan lenses."""

from __future__ import annotations

import json
from pathlib import Path

from vibecheck.graph import repo_graph_from_dict, repo_graph_to_dict

FIXTURE = (
    Path(__file__).resolve().parents[1]
    / "fixtures"
    / "integration_v21"
    / "multi_surface_app"
)


def _embedded_map_data(html: str) -> dict:
    marker = 'id="vc-map-data">'
    assert marker in html
    encoded = html.split(marker, 1)[1].split("</script>", 1)[0]
    return json.loads(encoded)


def test_map_cli_surfaces_and_graph_round_trip(
    run_cli, tree_snapshot, tmp_path: Path
) -> None:
    before = tree_snapshot(FIXTURE)

    json_result = run_cli(
        "map",
        FIXTURE,
        "--offline",
        "--lens",
        "all",
        "--json",
        "-",
    )
    assert json_result.returncode == 0, json_result.stderr
    graph_payload = json.loads(json_result.stdout)
    assert graph_payload["schema_version"] == "2.1"
    assert len(graph_payload["lens_scorecards"]) == 4
    assert graph_payload["nodes"]
    assert graph_payload["edges"]
    assert repo_graph_to_dict(repo_graph_from_dict(graph_payload)) == graph_payload

    mermaid_result = run_cli("map", FIXTURE, "--offline", "--mermaid", "-")
    assert mermaid_result.returncode == 0, mermaid_result.stderr
    mermaid = mermaid_result.stdout
    assert mermaid.startswith("flowchart LR\n%% vibecheck schema 2.1\n")
    assert "subgraph lane_client" in mermaid
    assert "subgraph lane_api" in mermaid
    assert "subgraph lane_logic" in mermaid
    assert "subgraph lane_data" in mermaid
    assert "subgraph lane_external" in mermaid
    assert "subgraph lane_infra" in mermaid
    assert "click " not in mermaid
    assert "javascript:" not in mermaid.lower()

    html_path = tmp_path / "v21-map.html"
    html_result = run_cli(
        "map",
        FIXTURE,
        "--offline",
        "--lens",
        "all",
        "--out",
        html_path,
    )
    assert html_result.returncode == 0, html_result.stderr
    html = html_path.read_text(encoding="utf-8")
    assert 'id="vc-map-root"' in html
    assert 'data-schema="2.1"' in html
    assert 'data-detail="auto"' in html
    assert 'data-detail-effective="full"' in html
    assert 'data-lens="architecture,boundaries,ops,reliability"' in html
    embedded = _embedded_map_data(html)
    assert embedded["graph"]["schema_version"] == "2.1"
    assert len(embedded["lenses"]) == 4
    assert embedded["findings"]

    assert tree_snapshot(FIXTURE) == before


def test_map_cli_detail_no_implicit_writes_and_usage_errors(
    run_cli, tmp_path: Path
) -> None:
    destination = tmp_path / "full-map.html"
    full_result = run_cli(
        "map",
        FIXTURE,
        "--offline",
        "--detail",
        "full",
        "--out",
        destination,
    )
    assert full_result.returncode == 0, full_result.stderr
    assert 'data-detail="full"' in destination.read_text(encoding="utf-8")
    assert 'data-detail-effective="full"' in destination.read_text(encoding="utf-8")

    clean_cwd = tmp_path / "clean-cwd"
    clean_cwd.mkdir()
    quiet_result = run_cli("map", FIXTURE, "--offline", cwd=clean_cwd)
    assert quiet_result.returncode == 0, quiet_result.stderr
    assert list(clean_cwd.iterdir()) == []

    mixed_stdout = run_cli(
        "map", FIXTURE, "--offline", "--json", "-", "--mermaid", "-"
    )
    assert mixed_stdout.returncode == 2
    assert mixed_stdout.stdout == ""

    invalid_lens = run_cli("map", FIXTURE, "--offline", "--lens", "unknown")
    assert invalid_lens.returncode == 2

    missing_target = run_cli("map", tmp_path / "missing", "--offline")
    assert missing_target.returncode == 2


def test_scan_lens_is_opt_in_and_clean_sample_stays_empty(
    run_cli, repo_root: Path
) -> None:
    default_result = run_cli(
        "scan",
        FIXTURE,
        "--offline",
        "--fail-on",
        "none",
        "--json",
        "-",
    )
    assert default_result.returncode == 0, default_result.stderr
    default_report = json.loads(default_result.stdout)
    assert not any(
        str(item.get("canonical_rule_id", "")).startswith("vibecheck.lens.")
        for item in default_report["findings"]
    )

    lens_result = run_cli(
        "scan",
        FIXTURE,
        "--offline",
        "--fail-on",
        "none",
        "--lens",
        "all",
        "--json",
        "-",
    )
    assert lens_result.returncode == 0, lens_result.stderr
    lens_report = json.loads(lens_result.stdout)
    canonical_ids = {
        item.get("canonical_rule_id") for item in lens_report["findings"]
    }
    assert "vibecheck.lens.architecture.orphan-module" in canonical_ids
    assert "vibecheck.lens.reliability.missing-healthcheck" in canonical_ids

    clean_sample = repo_root / "samples" / "clean_react_vite_ts"
    clean_result = run_cli(
        "scan",
        clean_sample,
        "--offline",
        "--fail-on",
        "none",
        "--json",
        "-",
    )
    assert clean_result.returncode == 0, clean_result.stderr
    clean_report = json.loads(clean_result.stdout)
    assert clean_report["findings"] == []
