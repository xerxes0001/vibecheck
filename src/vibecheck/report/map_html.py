"""Self-contained interactive SVG swimlane explorer for a ``RepoGraph``."""

from __future__ import annotations

from vibecheck.graph.models import RepoGraph
from vibecheck.models import Finding
from vibecheck.redaction import redact_text
from vibecheck.report._assets import (
    base_document,
    escape_attr,
    escape_text,
    json_script_element,
)
from vibecheck.report._map_assets import MAP_STYLE, rendered_map_script
from vibecheck.report._map_sections import (
    _render_flows,
    _render_inspector_initial,
    _render_node_payload,
    _render_reading_order,
    _render_scorecards,
    _truncation_message,
)
from vibecheck.report._map_svg import _render_svg
from vibecheck.report._map_view import (
    HTML_MAX_CLUSTERS,
    HTML_MAX_EDGES,
    HTML_MAX_FINDINGS_PER_NODE,
    HTML_MAX_FLOWS,
    HTML_MAX_NODES,
    MAP_DETAIL_AUTO_NODES,
    _safe_text,
    _select_clusters,
    _select_edges,
    _select_findings,
    _select_flows,
    _select_nodes,
)


def render_map_html(
    graph: RepoGraph,
    *,
    findings: tuple[Finding, ...] = (),
    detail: str = "auto",
    lens_selection: tuple[str, ...] = (),
    title: str = "VibeCheck Architecture Map",
) -> str:
    """Render a self-contained interactive architecture-map document."""
    if detail not in {"auto", "clustered", "full"}:
        raise ValueError(f"detail must be auto, clustered, or full; got {detail!r}")
    detail_effective = (
        "clustered"
        if detail == "auto" and len(graph.nodes) > MAP_DETAIL_AUTO_NODES
        else ("full" if detail == "auto" else detail)
    )
    safe_title = _safe_text(title)
    lens_values = tuple(redact_text(item) for item in lens_selection)
    selected_nodes = _select_nodes(graph)
    selected_clusters = _select_clusters(graph)
    selected_edges = _select_edges(graph, {node.id for node in selected_nodes})
    selected_flows = _select_flows(graph)
    selected_findings, findings_truncated = _select_findings(selected_nodes, findings)
    truncation_message = _truncation_message(
        graph,
        selected_nodes,
        selected_clusters,
        selected_edges,
        selected_flows,
        findings_truncated,
    )
    truncated = bool(truncation_message)
    payload = _render_node_payload(
        graph,
        selected_nodes,
        selected_clusters,
        selected_edges,
        selected_flows,
        selected_findings,
        lens_values,
    )
    body = f"""
  <main id="vc-map-root" class="vc-shell" data-schema="{escape_attr(graph.schema_version)}" data-detail="{escape_attr(detail)}" data-detail-effective="{escape_attr(detail_effective)}" data-lens="{escape_attr(",".join(lens_values))}" data-truncated="{str(truncated).lower()}">
    <header class="vc-header">
      <div>
        <h1>{escape_text(safe_title)}</h1>
        <p class="vc-subtitle">Offline architecture explorer · {len(graph.nodes)} nodes · {len(graph.edges)} edges</p>
      </div>
      <button type="button" id="vc-btn-theme" data-theme-toggle aria-label="Toggle color theme">Light / dark</button>
    </header>

    <section id="vc-toolbar" class="vc-toolbar" aria-label="Map controls">
      <label class="vc-search">Search
        <input id="vc-search" type="search" placeholder="Find a node or file" autocomplete="off">
      </label>
      <button type="button" id="vc-btn-zoom-in" aria-label="Zoom in">Zoom in</button>
      <button type="button" id="vc-btn-zoom-out" aria-label="Zoom out">Zoom out</button>
      <button type="button" id="vc-btn-reset">Reset view</button>
      <button type="button" id="vc-btn-detail-toggle" aria-pressed="{str(detail_effective == "clustered").lower()}">Clustered / Full</button>
      <div class="vc-pill-group" aria-label="Filter by layer">
        <button type="button" class="vc-pill" data-filter-layer="client" aria-pressed="true">Client</button>
        <button type="button" class="vc-pill" data-filter-layer="api" aria-pressed="true">API</button>
        <button type="button" class="vc-pill" data-filter-layer="logic" aria-pressed="true">Logic</button>
        <button type="button" class="vc-pill" data-filter-layer="data" aria-pressed="true">Data</button>
        <button type="button" class="vc-pill" data-filter-layer="external" aria-pressed="true">External</button>
        <button type="button" class="vc-pill" data-filter-layer="infra" aria-pressed="true">Infra</button>
      </div>
      <div class="vc-pill-group" aria-label="Filter by risk">
        <button type="button" class="vc-pill" data-filter-risk="fix_now" aria-pressed="true">Fix now</button>
        <button type="button" class="vc-pill" data-filter-risk="fix_soon" aria-pressed="true">Fix soon</button>
        <button type="button" class="vc-pill" data-filter-risk="minor" aria-pressed="true">Minor</button>
      </div>
    </section>

    <div class="vc-status-row">
      <p id="vc-status" aria-live="polite">Map ready.</p>
      <p id="vc-truncation">{escape_text(truncation_message)}</p>
    </div>

    <div class="vc-grid">
      <section class="vc-panel vc-board" aria-labelledby="vc-board-title">
        <h2 id="vc-board-title">Architecture swimlanes</h2>
        <div class="vc-board-scroll">
          {_render_svg(detail_effective=detail_effective, selected_nodes=selected_nodes, selected_clusters=selected_clusters, selected_edges=selected_edges)}
        </div>
      </section>

      <aside class="vc-sidebar" aria-label="Architecture details">
        <section id="vc-flows" class="vc-panel" aria-labelledby="vc-flows-title">
          <h2 id="vc-flows-title">Flows</h2>
          {_render_flows(selected_flows)}
        </section>
        <section id="vc-reading-order" class="vc-panel" aria-labelledby="vc-reading-title">
          <h2 id="vc-reading-title">Start Here</h2>
          {_render_reading_order(graph)}
        </section>
        <section id="vc-scorecards" class="vc-panel" aria-labelledby="vc-scorecards-title">
          <h2 id="vc-scorecards-title">Scorecards</h2>
          {_render_scorecards(graph)}
        </section>
      </aside>
    </div>

    <aside id="vc-inspector" class="vc-panel vc-inspector" aria-label="Node inspector" hidden>
      <button type="button" class="vc-close" id="vc-inspector-close" aria-label="Close inspector">Close</button>
      <h2 id="vc-inspector-title">Node inspector</h2>
      <dl>
        {_render_inspector_initial(selected_nodes[0] if selected_nodes else None)}
      </dl>
      <div class="vc-inspector-section">
        <h3>Findings</h3>
        <div data-inspector-findings></div>
      </div>
      <button type="button" id="vc-copy-fix" class="vc-copy-fix copy-btn" data-copy-target="vc-fix-prompt">Copy fix prompt</button>
      <span id="vc-fix-prompt" hidden></span>
    </aside>
  </main>
"""
    body += "\n" + json_script_element("vc-map-data", payload)
    return base_document(
        title=safe_title,
        body=body,
        extra_css=MAP_STYLE,
        scripts=(rendered_map_script(),),
        skip_href="#vc-svg",
        skip_label="Skip to architecture map",
    )


__all__ = [
    "HTML_MAX_CLUSTERS",
    "HTML_MAX_EDGES",
    "HTML_MAX_FINDINGS_PER_NODE",
    "HTML_MAX_FLOWS",
    "HTML_MAX_NODES",
    "MAP_DETAIL_AUTO_NODES",
    "render_map_html",
]
