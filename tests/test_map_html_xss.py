"""Adversarial escaping and redaction tests for the interactive map HTML."""

from __future__ import annotations

import json
import re
from pathlib import Path

from vibecheck.graph.models import (
    EdgeKind,
    GraphEdge,
    GraphNode,
    Layer,
    NodeKind,
    RepoGraph,
    RequestFlow,
)
from vibecheck.models import Confidence, Finding, Severity
from vibecheck.report.map_html import render_map_html

FIXTURE = Path(__file__).parent / "fixtures" / "map" / "hostile-payloads.json"


def _hostile_graph() -> tuple[RepoGraph, tuple[Finding, ...]]:
    payloads = json.loads(FIXTURE.read_text(encoding="utf-8"))
    poisoned_label = payloads["labels"][1]
    poisoned_file = payloads["files"][0]
    poisoned_route = payloads["routes"][0]
    poisoned_env = payloads["env"][1]
    script_payload = "</script><script>alert(1)</script>"
    separator_payload = "before\u2028middle\u2029after"

    client = GraphNode(
        id="file:web/app.tsx",
        kind=NodeKind.UI_PAGE,
        layer=Layer.CLIENT,
        label=f"A & B {script_payload} {separator_payload}",
        file="web/app.tsx",
        role_summary='Hostile "role" & <b>markup</b>',
        exports=("default",),
    )
    route = GraphNode(
        id="route:api.py:8:/api/items",
        kind=NodeKind.API_ROUTE,
        layer=Layer.API,
        label=f"GET {poisoned_route}",
        file=poisoned_file,
        line=8,
        role_summary=script_payload,
        env_reads=(poisoned_env,),
        finding_ids=("vc_hostile",),
        max_severity=Severity.FIX_NOW,
        finding_counts={"fix_now": 1, "fix_soon": 0, "minor": 0},
    )
    service = GraphNode(
        id="file:service.py",
        kind=NodeKind.SERVICE_MODULE,
        layer=Layer.LOGIC,
        label=poisoned_label,
        file="service.py",
        role_summary="AKIA1234567890B3VC",
    )
    graph = RepoGraph(
        generated_at="2026-12-27T00:00:00Z",
        target=".",
        nodes=(client, route, service),
        edges=(
            GraphEdge(
                id="e:client|call|route",
                source=client.id,
                target=route.id,
                kind=EdgeKind.CALLS_API,
                confidence=Confidence.HIGH,
                label=f"calls {script_payload}",
            ),
        ),
        flows=(
            RequestFlow(
                id="flow:hostile",
                entry=client.id,
                exit=route.id,
                steps=(client.id, route.id),
                method="GET",
                path=poisoned_route,
                risk=Severity.FIX_NOW,
                risk_reason=script_payload,
            ),
        ),
    )
    finding = Finding(
        id="vc_hostile",
        fingerprint="hostile",
        tool="builtin",
        rule="hostile",
        canonical_rule_id="vibecheck.hostile",
        title=script_payload,
        severity=Severity.FIX_NOW,
        file=poisoned_file,
        line=8,
        snippet="AKIA1234567890B3VC",
        plain_explanation="</script><script>alert(2)</script>",
        fix_prompt=f"Remove {script_payload} and AKIA1234567890B3VC",
    )
    return graph, (finding,)


def test_csp_is_exact_and_page_is_self_contained() -> None:
    graph, findings = _hostile_graph()
    rendered = render_map_html(graph, findings=findings)

    expected = (
        "default-src 'none'; script-src 'unsafe-inline'; "
        "style-src 'unsafe-inline'; img-src data:; base-uri 'none'; "
        "form-action 'none'; connect-src 'none'"
    )
    assert f'content="{expected}"' in rendered
    assert "http://" not in rendered
    assert "https://" not in rendered
    assert "<link" not in rendered
    assert not re.search(r"<script[^>]+\bsrc=", rendered, flags=re.IGNORECASE)


def test_hostile_payload_is_escaped_and_redacted() -> None:
    graph, findings = _hostile_graph()
    rendered = render_map_html(graph, findings=findings)

    assert "</script><script>alert(1)</script>" not in rendered
    assert "</script><script>alert(2)</script>" not in rendered
    assert "\\u003c/script\\u003e" in rendered
    assert "AKIA1234567890B3VC" not in rendered
    assert "data-node-id=" in rendered
    assert 'id="vc-lane-client"' in rendered
    assert "Set-Cookie" not in rendered


def test_embedded_json_is_parseable_and_safely_escaped() -> None:
    graph, findings = _hostile_graph()
    rendered = render_map_html(graph, findings=findings, lens_selection=("reliability",))

    match = re.search(
        r'<script type="application/json" id="vc-map-data">(.*?)</script>',
        rendered,
        flags=re.DOTALL,
    )
    assert match is not None
    raw_json = match.group(1)

    assert "\\u003c/script\\u003e" in raw_json
    assert "\\u0026" in raw_json
    assert "\\u2028" in raw_json
    assert "\\u2029" in raw_json
    assert "\u2028" not in rendered
    assert "\u2029" not in rendered
    assert "</script" not in raw_json.lower()

    payload = json.loads(raw_json)
    assert payload["graph"]["schema_version"] == "2.1"
    assert len(payload["graph"]["nodes"]) == 3
    assert payload["lenses"] == ["reliability"]
    assert payload["findings"]
    assert payload["findings"][0]["id"] == "vc_hostile"
    assert "AKIA1234567890B3VC" not in raw_json


def test_server_rendered_text_cannot_create_markup() -> None:
    graph, findings = _hostile_graph()
    rendered = render_map_html(
        graph,
        findings=findings,
        title='<img src=x onerror="alert(1)">',
    )

    assert "<img src=x onerror=" not in rendered
    assert "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;" in rendered
    assert "Hostile &quot;role&quot; &amp; &lt;b&gt;markup&lt;/b&gt;" in rendered
