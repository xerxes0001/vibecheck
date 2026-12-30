"""Contract tests for the self-contained interactive architecture map."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from vibecheck.graph.models import (
    ClusterKind,
    ClusterSummary,
    Confidence,
    EdgeKind,
    GraphEdge,
    GraphNode,
    Layer,
    LensScorecard,
    LensStatus,
    NodeKind,
    ReadingStep,
    RepoGraph,
    RequestFlow,
)
from vibecheck.models import Finding, Severity
from vibecheck.report import render_map_html
from vibecheck.report.map_html import (
    HTML_MAX_CLUSTERS,
    HTML_MAX_EDGES,
    HTML_MAX_FINDINGS_PER_NODE,
    HTML_MAX_FLOWS,
    HTML_MAX_NODES,
    MAP_DETAIL_AUTO_NODES,
)


def _node(index: int, *, layer: Layer = Layer.LOGIC) -> GraphNode:
    node_id = f"file:src/module_{index:03d}.py"
    return GraphNode(
        id=node_id,
        kind=NodeKind.SERVICE_MODULE,
        layer=layer,
        label=f"Module {index}",
        file=f"src/module_{index:03d}.py",
        cluster="cluster:src",
        role_summary=f"Handles request flow {index}.",
        max_severity=Severity.FIX_NOW if index == 0 else None,
    )


def _cluster(index: int, members: list[str]) -> ClusterSummary:
    return ClusterSummary(
        id=f"cluster:src{index}",
        label=f"src{index}",
        kind=ClusterKind.DIRECTORY,
        root=f"src{index}",
        node_count=len(members),
        file_count=len(members),
        max_severity=Severity.FIX_NOW if index == 0 else None,
        members=tuple(members),
        representative=members[0] if members else "",
    )


def _small_graph(node_count: int = 5) -> RepoGraph:
    del node_count
    nodes = (
        _node(0, layer=Layer.CLIENT),
        _node(1, layer=Layer.API),
        _node(2, layer=Layer.LOGIC),
        _node(3, layer=Layer.DATA),
        _node(4, layer=Layer.EXTERNAL),
    )
    edges = (
        GraphEdge(
            id="edge:client-api",
            source=nodes[0].id,
            target=nodes[1].id,
            kind=EdgeKind.CALLS_API,
            confidence=Confidence.HIGH,
            label="GET /items",
        ),
        GraphEdge(
            id="edge:api-logic",
            source=nodes[1].id,
            target=nodes[2].id,
            kind=EdgeKind.IMPORTS,
            confidence=Confidence.HIGH,
        ),
    )
    return RepoGraph(
        generated_at="2026-12-27T00:00:00Z",
        target=".",
        nodes=nodes,
        edges=edges,
        flows=(
            RequestFlow(
                id="flow:items",
                entry=nodes[0].id,
                exit=nodes[2].id,
                steps=(nodes[0].id, nodes[1].id, nodes[2].id),
                method="GET",
                path="/items",
                risk=Severity.FIX_NOW,
                risk_reason="fix_now finding in src/route.py",
            ),
        ),
        reading_order=(
            ReadingStep(
                rank=1,
                node_id=nodes[1].id,
                file=nodes[1].file,
                title="API entry",
                score=75,
                reasons=("entrypoint", "defines 1 API routes"),
            ),
        ),
        clusters=(
            ClusterSummary(
                id="cluster:src",
                label="src",
                kind=ClusterKind.DIRECTORY,
                root="src",
                node_count=len(nodes),
                file_count=len(nodes),
                max_severity=Severity.FIX_NOW,
                members=tuple(node.id for node in nodes),
                representative=nodes[0].id,
            ),
        ),
        lens_scorecards=(
            LensScorecard(
                lens="reliability",
                title="Reliability",
                status=LensStatus.WARN,
                score=90,
                finding_count=1,
                fix_soon=1,
                rationale="1 finding(s): 0 fix_now, 1 fix_soon, 0 minor.",
                top_rules=("vibecheck.lens.reliability.missing-healthcheck",),
            ),
        ),
    )


def test_constants_and_public_export() -> None:
    assert MAP_DETAIL_AUTO_NODES == 40
    assert HTML_MAX_NODES == 250
    assert HTML_MAX_CLUSTERS == 60
    assert HTML_MAX_EDGES == 600
    assert HTML_MAX_FLOWS == 24
    assert HTML_MAX_FINDINGS_PER_NODE == 8
    assert callable(render_map_html)


def test_required_shell_ids_and_attributes() -> None:
    rendered = render_map_html(_small_graph(), lens_selection=("reliability", "ops"))

    required = (
        'id="vc-map-root"',
        'data-schema="2.1"',
        'data-detail="auto"',
        'data-detail-effective="full"',
        'data-lens="reliability,ops"',
        'data-truncated="false"',
        'id="vc-toolbar"',
        'id="vc-btn-zoom-in"',
        'id="vc-btn-zoom-out"',
        'id="vc-btn-reset"',
        'id="vc-btn-detail-toggle"',
        'id="vc-btn-theme"',
        'id="vc-search"',
        'id="vc-svg"',
        'id="vc-canvas"',
        'id="vc-flows"',
        'id="vc-reading-order"',
        'id="vc-scorecards"',
        'id="vc-inspector"',
        'data-inspector-role',
        'data-inspector-file',
        'data-inspector-callers',
        'data-inspector-callees',
        'data-inspector-env',
        'data-inspector-external',
        'data-inspector-findings',
        'id="vc-copy-fix"',
        'id="vc-status"',
        'aria-live="polite"',
        'id="vc-truncation"',
    )
    for marker in required:
        assert marker in rendered, marker
    for layer in ("client", "api", "logic", "data", "external", "infra"):
        assert f'id="vc-lane-{layer}"' in rendered
        assert f'data-filter-layer="{layer}"' in rendered
    for risk in ("fix_now", "fix_soon", "minor"):
        assert f'data-filter-risk="{risk}"' in rendered
    assert 'role="img"' in rendered
    assert "Flows" in rendered
    assert "Start Here" in rendered
    assert "Reliability" in rendered


def test_auto_detail_switches_at_40_nodes() -> None:
    forty = RepoGraph(
        nodes=tuple(_node(index) for index in range(40)),
        clusters=(_cluster(0, [f"file:src/module_{i:03d}.py" for i in range(40)]),),
    )
    forty_one = RepoGraph(
        nodes=tuple(_node(index) for index in range(41)),
        clusters=(
            _cluster(0, [f"file:src/module_{i:03d}.py" for i in range(20)]),
            _cluster(1, [f"file:src/module_{i:03d}.py" for i in range(20, 41)]),
        ),
    )

    forty_html = render_map_html(forty)
    clustered_html = render_map_html(forty_one)
    full_html = render_map_html(forty_one, detail="full")

    assert 'data-detail-effective="full"' in forty_html
    assert 'data-detail-effective="clustered"' in clustered_html
    assert "data-cluster-id=" in clustered_html
    assert 'data-detail="full"' in full_html
    assert 'data-detail-effective="full"' in full_html
    assert "data-node-id=" in full_html


def test_detail_mode_validation() -> None:
    with pytest.raises(ValueError, match="detail"):
        render_map_html(_small_graph(), detail="everything")


def test_caps_and_truncation_are_enforced() -> None:
    nodes = tuple(_node(index) for index in range(HTML_MAX_NODES + 10))
    edges = tuple(
        GraphEdge(
            id=f"edge:{index}",
            source=nodes[index % len(nodes)].id,
            target=nodes[(index + 1) % len(nodes)].id,
            kind=EdgeKind.IMPORTS,
            confidence=Confidence.HIGH,
        )
        for index in range(HTML_MAX_EDGES + 20)
    )
    clusters = tuple(
        _cluster(index, [nodes[index % len(nodes)].id])
        for index in range(HTML_MAX_CLUSTERS + 4)
    )
    flows = tuple(
        RequestFlow(
            id=f"flow:{index}",
            entry=nodes[0].id,
            exit=nodes[1].id,
            steps=(nodes[0].id, nodes[1].id),
        )
        for index in range(HTML_MAX_FLOWS + 5)
    )
    graph = RepoGraph(
        nodes=nodes,
        edges=edges,
        clusters=clusters,
        flows=flows,
        target=".",
    )
    findings = tuple(
        Finding(
            id=f"vc_{index}",
            fingerprint=f"fp_{index}",
            file=nodes[0].file,
            line=index + 1,
            title=f"Finding {index}",
            severity=Severity.FIX_SOON,
        )
        for index in range(HTML_MAX_FINDINGS_PER_NODE + 3)
    )

    rendered = render_map_html(graph, findings=findings, detail="full")
    match = re.search(
        r'<script type="application/json" id="vc-map-data">(.*?)</script>',
        rendered,
        flags=re.DOTALL,
    )
    assert match is not None
    data = json.loads(match.group(1))

    assert len(data["graph"]["nodes"]) == HTML_MAX_NODES
    assert len(data["graph"]["edges"]) <= HTML_MAX_EDGES
    assert len(data["graph"]["clusters"]) == HTML_MAX_CLUSTERS
    assert len(data["graph"]["flows"]) == HTML_MAX_FLOWS
    assert len(data["findings"]) <= HTML_MAX_FINDINGS_PER_NODE
    assert 'data-truncated="true"' in rendered
    assert "Trace flows to inform scope." not in rendered


def test_no_dynamic_markup_apis_are_used_in_source_contract() -> None:
    rendered = render_map_html(_small_graph())
    assert "innerHTML" not in rendered
    assert "document.write" not in rendered


def _script_source(rendered: str) -> str:
    scripts = re.findall(
        r"<script(?![^>]*application/json)[^>]*>(.*?)</script>",
        rendered,
        flags=re.DOTALL | re.IGNORECASE,
    )
    assert scripts
    return "\n".join(scripts)


def _interaction_graph(node_count: int = 4) -> RepoGraph:
    nodes = tuple(
        _node(
            index,
            layer=(Layer.CLIENT, Layer.API, Layer.LOGIC, Layer.DATA)[index % 4],
        )
        for index in range(node_count)
    )
    edges = tuple(
        GraphEdge(
            id=f"edge:{index}",
            source=nodes[index].id,
            target=nodes[(index + 1) % node_count].id,
            kind=EdgeKind.IMPORTS,
            confidence=Confidence.HIGH,
            label=f"connects {index}",
        )
        for index in range(max(0, node_count - 1))
    )
    half = max(1, node_count // 2)
    clusters = (
        _cluster(0, [node.id for node in nodes[:half]]),
        _cluster(1, [node.id for node in nodes[half:]]),
    )
    return RepoGraph(
        generated_at="2026-12-27T00:00:00Z",
        target=".",
        nodes=nodes,
        edges=edges,
        clusters=clusters,
        flows=(
            RequestFlow(
                id="flow:interactive",
                entry=nodes[0].id,
                exit=nodes[-1].id,
                steps=(nodes[0].id, nodes[-1].id),
                method="GET",
                path="/api/items",
                risk=Severity.FIX_NOW,
                risk_reason="fix_now finding in src/module_000.py",
            ),
        ),
        reading_order=(
            ReadingStep(
                rank=1,
                node_id=nodes[0].id,
                file=nodes[0].file,
                title="Start with Client UI",
            ),
        ),
        lens_scorecards=(
            LensScorecard(
                lens="reliability",
                title="Reliability",
                status=LensStatus.PASS,
                score=100,
                rationale="No findings across 3 reliability rules.",
            ),
        ),
    )


def test_interaction_hooks_and_accessibility_contract() -> None:
    rendered = render_map_html(_interaction_graph(41))
    script = _script_source(rendered)

    assert 'id="vc-btn-detail-toggle"' in rendered
    assert "data-cluster-id=" in rendered
    assert "innerHTML" not in script
    assert "document.write" not in script
    assert "prefers-color-scheme" in rendered
    assert "@media (max-width: 720px)" in rendered
    assert "focus-visible" in rendered
    for event_name in ("click", "keydown", "input", "wheel", "pointerdown"):
        assert event_name in script
    for behavior in (
        "addEventListener",
        "textContent",
        "createElementNS",
        "navigator.clipboard",
        "execCommand",
        "data-theme",
        "Escape",
        "is-trace",
        "is-dimmed",
        "is-hidden",
        "data-cluster-id",
    ):
        assert behavior in script


def test_embedded_javascript_passes_node_check(tmp_path: Path) -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    rendered = render_map_html(_interaction_graph())
    script = _script_source(rendered)
    source_path = tmp_path / "map.js"
    source_path.write_text(script, encoding="utf-8")

    result = subprocess.run(
        [node, "--check", str(source_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_playwright_interactions_and_responsive_overflow(tmp_path: Path) -> None:
    sync_api = pytest.importorskip("playwright.sync_api")
    rendered = render_map_html(
        _interaction_graph(41),
        findings=(
            Finding(
                id="vc_click",
                fingerprint="click",
                file="src/module_000.py",
                line=3,
                title="Fix this route",
                severity=Severity.FIX_NOW,
                fix_prompt="Add an auth guard to the route.",
            ),
        ),
    )
    html_path = tmp_path / "map.html"
    html_path.write_text(rendered, encoding="utf-8")
    page_errors: list[str] = []
    console_errors: list[str] = []

    with sync_api.sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.on("pageerror", lambda error: page_errors.append(str(error)))
        page.on(
            "console",
            lambda message: console_errors.append(message.text)
            if message.type == "error"
            else None,
        )
        page.goto(html_path.as_uri(), wait_until="load")
        page.wait_for_selector("#vc-status:has-text('Map ready')")

        assert page.locator("#vc-map-root").get_attribute("data-detail-effective") == "clustered"
        assert page.locator(".vc-cluster[data-cluster-id]").count() == 2
        assert page.evaluate(
            "document.documentElement.scrollWidth <= window.innerWidth"
        )

        page.locator(".vc-cluster[data-cluster-id]").first.click()
        page.wait_for_selector("#vc-map-root[data-detail-effective='full']")
        assert page.locator(".vc-node[data-node-id]:not(.vc-cluster)").count() >= 20
        assert page.locator("#vc-inspector").is_visible()

        page.locator('#vc-btn-detail-toggle').click()
        page.wait_for_selector("#vc-map-root[data-detail-effective='clustered']")
        assert page.locator(".vc-cluster[data-cluster-id]").count() == 2

        page.locator('.vc-node[data-kind="cluster"]').first.click()
        page.locator("#vc-inspector").wait_for(state="visible")
        assert page.locator("[data-inspector-role]").text_content()
        assert page.locator("[data-inspector-file]").text_content()

        page.locator("#vc-search").fill("module 1")
        page.wait_for_timeout(50)
        hidden_count = page.locator(".vc-node.is-hidden").count()
        assert hidden_count > 0
        page.locator("#vc-search").fill("")
        page.wait_for_timeout(50)

        risk_pill = page.locator('[data-filter-risk="fix_now"]')
        risk_pill.click()
        assert risk_pill.get_attribute("aria-pressed") == "false"
        risk_pill.click()

        page.locator(".vc-flow").first.click()
        assert page.locator(".vc-node.is-trace").count() >= 1
        page.locator(".vc-reading-step").first.click()
        assert page.locator("#vc-inspector").is_visible()
        assert page.locator("[data-inspector-callers]").text_content()
        assert page.locator("[data-inspector-callees]").text_content()

        transform_before = page.locator("#vc-canvas").get_attribute("transform")
        page.locator("#vc-btn-zoom-in").click()
        transform_after = page.locator("#vc-canvas").get_attribute("transform")
        assert transform_after != transform_before
        page.locator("#vc-btn-reset").click()
        assert page.locator("#vc-canvas").get_attribute("transform") in {
            None,
            "translate(0 0) scale(1)",
        }

        page.locator("#vc-btn-theme").click()
        assert page.locator("html").get_attribute("data-theme") in {"dark", "light"}

        page.keyboard.press("Escape")
        assert page.locator("#vc-inspector").is_hidden()

        page.locator(".vc-node[data-node-id]:not(.vc-cluster)").first.click()
        page.locator("#vc-inspector").wait_for(state="visible")
        inspector_role = page.locator("[data-inspector-role]").text_content()
        assert inspector_role
        assert "Fix this route" in page.locator("[data-inspector-findings]").text_content()
        page.locator("#vc-copy-fix").click()
        page.wait_for_timeout(50)
        status_text = page.locator("#vc-status").text_content()
        assert status_text
        assert "copied" in status_text.lower() or "copy unavailable" in status_text.lower()

        page.set_viewport_size({"width": 390, "height": 844})
        page.wait_for_timeout(50)
        assert page.evaluate(
            "document.documentElement.scrollWidth <= window.innerWidth"
        )

        browser.close()

    assert page_errors == []
    assert console_errors == []

