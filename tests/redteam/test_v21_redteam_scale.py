"""v2.1 scale, cap, and live large-repo performance red-team tests."""

from __future__ import annotations

import dataclasses
import json
import re
import time
from pathlib import Path

import pytest

from vibecheck.config import load_config
from vibecheck.export.mermaid import MERMAID_MAX_NODES, to_mermaid
from vibecheck.graph.models import repo_graph_to_json
from vibecheck.graph.service import build_map_bundle
from vibecheck.mcp_tools import call_tool
from vibecheck.report.map_html import (
    HTML_MAX_EDGES,
    HTML_MAX_FLOWS,
    HTML_MAX_NODES,
    render_map_html,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
_SCALE_TARGET = 15.0


def _offline_config(root: Path):
    return dataclasses.replace(
        load_config(root),
        offline=True,
        fail_on=None,
        cache_enabled=False,
    )


def _mcp_payload(envelope: dict) -> tuple[str, dict]:
    assert envelope["isError"] is False, envelope.get("content")
    text = envelope["content"][0]["text"]
    payload = envelope["structuredContent"]
    assert json.loads(text) == payload
    return text, payload


def _node_elements(html: str) -> int:
    return len(re.findall(r'<g class="vc-node(?: vc-cluster)?"', html))


def test_scale_generation_is_fast_and_capped(scale_repo_v21: Path) -> None:
    started = time.perf_counter()
    bundle = build_map_bundle(
        scale_repo_v21,
        config=_offline_config(scale_repo_v21),
        lens_selection=("all",),
    )
    elapsed = time.perf_counter() - started

    assert elapsed < _SCALE_TARGET
    assert len(bundle.graph.nodes) > 500
    assert bundle.graph.edges
    assert bundle.graph.metrics.cluster_count <= 40
    assert bundle.graph.metrics.node_count == len(bundle.graph.nodes)

    html = render_map_html(
        bundle.graph,
        findings=bundle.findings,
        detail="auto",
    )
    assert 'data-detail-effective="clustered"' in html
    assert 'data-truncated="true"' in html
    assert html.count('class="vc-node vc-cluster"') <= 60
    assert _node_elements(html) <= HTML_MAX_NODES
    assert html.count('class="vc-edge"') <= HTML_MAX_EDGES
    assert html.count('class="vc-flow"') <= HTML_MAX_FLOWS

    mermaid = to_mermaid(bundle.graph)
    node_lines = re.findall(r"^\s*n\d{3}\[", mermaid, re.MULTILINE)
    assert len(node_lines) <= MERMAID_MAX_NODES
    assert len(mermaid.splitlines()) < 500
    assert "%% nodes omitted:" in mermaid

    graph = json.loads(repo_graph_to_json(bundle.graph))
    assert graph["target"] == scale_repo_v21.name
    assert graph["metrics"]["node_count"] > 500


def test_scale_full_detail_and_mcp_budget(scale_bundle_v21, scale_repo_v21: Path) -> None:
    html = render_map_html(
        scale_bundle_v21.graph,
        findings=scale_bundle_v21.findings,
        detail="full",
    )
    assert 'data-detail-effective="full"' in html
    assert _node_elements(html) <= HTML_MAX_NODES
    assert html.count('class="vc-edge"') <= HTML_MAX_EDGES
    assert html.count('class="vc-flow"') <= HTML_MAX_FLOWS

    envelope = call_tool(
        "vibecheck_map",
        {
            "path": str(scale_repo_v21),
            "offline": True,
            "detail": "clustered",
            "max_nodes": 200,
            "lens": "all",
        },
    )
    text, payload = _mcp_payload(envelope)
    assert len(text) <= 33_500
    assert payload["schema_version"] == "2.1"
    assert payload["detail"] == "clustered"
    assert len(payload["nodes"]) <= 200
    assert payload["truncation"]["total"] == payload["node_count"]
    assert payload["truncation"]["shown"] == len(payload["nodes"])
    assert payload["truncation"]["omitted_nodes"] == max(
        0, payload["node_count"] - len(payload["nodes"])
    )
    assert not payload["target"].startswith(("/", "~"))
    assert "/root/" not in text
    assert "/tmp/" not in text


def test_preptracker_map_when_available() -> None:
    pointer = Path("/tmp/preptracker-path.txt")
    if not pointer.is_file():
        pytest.skip("PrepTracker fixture path is not present")
    target = Path(pointer.read_text(encoding="utf-8").strip())
    if not target.is_dir():
        pytest.skip("PrepTracker fixture directory is not present")

    started = time.perf_counter()
    bundle = build_map_bundle(
        target,
        config=_offline_config(target),
        lens_selection=("all",),
    )
    elapsed = time.perf_counter() - started
    assert elapsed < _SCALE_TARGET
    assert bundle.graph.metrics.node_count > 0
    assert bundle.graph.metrics.cluster_count <= 40
    html = render_map_html(bundle.graph, findings=bundle.findings, detail="auto")
    assert "/tmp/" not in html
    assert "/root/" not in html
    assert bundle.graph.target == target.name
