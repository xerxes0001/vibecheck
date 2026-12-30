"""Sidebar section rendering and interaction controller for architecture map."""

from __future__ import annotations

from typing import Final

from vibecheck.graph.models import (
    ClusterSummary,
    GraphEdge,
    GraphNode,
    RepoGraph,
    RequestFlow,
)
from vibecheck.models import model_to_dict
from vibecheck.redaction import redact_payload
from vibecheck.report._assets import escape_text
from vibecheck.report._map_view import (
    HTML_MAX_FINDINGS_PER_NODE,
    _e,
    _safe_text,
)

MAP_INTERACTION_SCRIPT: Final[str] = """
  function inspectNode(node) {
    var incoming = [], outgoing = [], external = [], findings = findingsFor(node);
    graph.edges.forEach(function (edge) {
      if (edge.target === node.id) { incoming.push(labelFor(edge.source)); }
      if (edge.source === node.id) {
        outgoing.push(labelFor(edge.target));
        var target = nodeById[edge.target];
        if (target && target.kind === "external_service") { external.push(target.label || target.id); }
      }
    });
    fillInspector(node.role_summary || String(node.kind || "node").replace(/_/g, " "),
      node.file ? node.file + (node.line ? ":" + node.line : "") : "Generated graph node",
      incoming, outgoing, node.env_reads || [], external);
    showFindings(findings);
    setPrompt(findings.length && findings[0].fix_prompt ? findings[0].fix_prompt :
      "Review " + (node.file || node.label || node.id) + " and preserve existing behavior.");
  }
  function inspectCluster(cluster) {
    var members = (cluster.members || []).map(function (id) { return nodeById[id]; }).filter(Boolean);
    var ids = {}, incoming = [], outgoing = [], env = [], external = [], findings = [], seen = {};
    members.forEach(function (node) { ids[node.id] = true; });
    graph.edges.forEach(function (edge) {
      if (ids[edge.source] && !ids[edge.target]) { outgoing.push(labelFor(edge.target)); }
      if (ids[edge.target] && !ids[edge.source]) { incoming.push(labelFor(edge.source)); }
    });
    members.forEach(function (node) {
      (node.env_reads || []).forEach(function (name) { if (env.indexOf(name) < 0) { env.push(name); } });
      findingsFor(node).forEach(function (finding) {
        if (!seen[finding.id]) { seen[finding.id] = true; findings.push(finding); }
      });
      if (node.kind === "external_service" && external.indexOf(node.label) < 0) { external.push(node.label || node.id); }
    });
    fillInspector("Architecture cluster containing " + members.length + " node(s)",
      (cluster.file_count || members.length) + " file(s)", incoming, outgoing, env, external);
    showFindings(findings.slice(0, 8));
    setPrompt(findings.length && findings[0].fix_prompt ? findings[0].fix_prompt :
      "Review the " + (cluster.label || cluster.id) + " architecture cluster and its boundaries.");
  }
  function fillInspector(role, file, callers, callees, env, external) {
    [["data-inspector-role", role], ["data-inspector-file", file], ["data-inspector-callers", callers.join(", ")],
      ["data-inspector-callees", callees.join(", ")], ["data-inspector-env", env.join(", ")],
      ["data-inspector-external", external.join(", ")]].forEach(function (pair) {
      var field = inspector.querySelector("[" + pair[0] + "]");
      if (field) { field.textContent = pair[1] || "None"; }
    });
  }
  function showFindings(findings) {
    var holder = inspector.querySelector("[data-inspector-findings]");
    if (!holder) { return; }
    clear(holder);
    if (!findings.length) {
      var empty = document.createElement("p"); empty.className = "vc-empty";
      empty.textContent = "No findings attached."; holder.appendChild(empty); return;
    }
    var list = document.createElement("ul");
    findings.forEach(function (finding) {
      var item = document.createElement("li"), title = document.createElement("strong"), severity = document.createElement("span");
      title.textContent = finding.title || finding.rule || finding.id;
      severity.textContent = " · " + String(finding.severity || "minor").replace("_", " ");
      item.appendChild(title); item.appendChild(severity);
      var explanation = document.createElement("p");
      explanation.textContent = finding.plain_explanation || finding.fix_prompt || "";
      item.appendChild(explanation); list.appendChild(item);
    });
    holder.appendChild(list);
  }
  function setPrompt(text) { var field = document.getElementById("vc-fix-prompt"); if (field) { field.textContent = text; } }
  function openInspector(element) {
    var nodeId = element.getAttribute("data-node-id"), clusterId = element.getAttribute("data-cluster-id");
    var title = document.getElementById("vc-inspector-title");
    if (nodeById[nodeId]) { inspectNode(nodeById[nodeId]); if (title) { title.textContent = labelFor(nodeId); } }
    else if (clusterId && clusterById[clusterId]) {
      inspectCluster(clusterById[clusterId]);
      if (title) { title.textContent = clusterById[clusterId].label || clusterId; }
    } else {
      var label = element.querySelector(".vc-node-label"), file = element.querySelector(".vc-node-file");
      fillInspector("Architecture cluster", file ? file.textContent : "", [], [], [], []);
      showFindings([]); setPrompt("Review " + (label ? label.textContent : nodeId));
      if (title) { title.textContent = label ? label.textContent : nodeId; }
    }
    inspector.hidden = false; state.selectedId = nodeId; highlight(nodeId); setStatus("Inspecting " + labelFor(nodeId) + ".");
  }
  function closeInspector() {
    inspector.hidden = true; state.selectedId = null;
    Array.prototype.forEach.call(svg.querySelectorAll(".is-trace, .is-dimmed"), function (node) {
      node.classList.remove("is-trace", "is-dimmed");
    });
    setStatus("Inspector closed.");
  }
  function focusFlow(id) {
    var flow = graph.flows.filter(function (item) { return item.id === id; })[0], steps = {};
    if (!flow) { return; }
    (flow.steps || []).forEach(function (step) { steps[step] = true; steps[clusterForNode(step)] = true; });
    Array.prototype.forEach.call(svg.querySelectorAll(".vc-node"), function (node) {
      var on = Boolean(steps[node.getAttribute("data-node-id")]);
      node.classList.toggle("is-trace", on); node.classList.toggle("is-dimmed", !on);
    });
    Array.prototype.forEach.call(svg.querySelectorAll(".vc-edge"), function (edge) {
      var on = Boolean(steps[edge.getAttribute("data-source")] || steps[edge.getAttribute("data-target")]);
      edge.classList.toggle("is-trace", on); edge.classList.toggle("is-dimmed", !on);
    });
    setStatus("Flow highlighted: " + (flow.method || "") + " " + (flow.path || flow.id));
  }
  root.addEventListener("click", function (event) {
    var target = event.target, node = target && target.closest ? target.closest(".vc-node") : null;
    if (node) {
      openInspector(node);
      var clusterId = node.getAttribute("data-cluster-id");
      if (clusterId) { setTimeout(function () { renderView("full", clusterId); }, 0); }
      return;
    }
    var flow = target && target.closest ? target.closest("[data-flow-id]") : null;
    if (flow) { focusFlow(flow.getAttribute("data-flow-id")); return; }
    var reading = target && target.closest ? target.closest("[data-reading-node]") : null;
    if (reading) {
      var id = reading.getAttribute("data-reading-node"), found = null;
      Array.prototype.forEach.call(svg.querySelectorAll(".vc-node"), function (item) {
        if (item.getAttribute("data-node-id") === id) { found = item; }
      });
      if (found) { openInspector(found); } else { setStatus("That reading-order node is outside the current view."); }
      return;
    }
    var filter = target && target.closest ? target.closest("[data-filter-layer], [data-filter-risk]") : null;
    if (filter) {
      filter.setAttribute("aria-pressed", filter.getAttribute("aria-pressed") === "true" ? "false" : "true");
      applyFilters(); return;
    }
    var button = target && target.closest ? target.closest("button") : null;
    if (!button) { return; }
    if (button.id === "vc-btn-zoom-in") { setZoom(state.zoom * 1.2); }
    else if (button.id === "vc-btn-zoom-out") { setZoom(state.zoom / 1.2); }
    else if (button.id === "vc-btn-reset") { state.zoom = 1; state.panX = 0; state.panY = 0; applyTransform(); setStatus("View reset."); }
    else if (button.id === "vc-btn-detail-toggle") {
      renderView(state.detail === "clustered" ? "full" : "clustered", null);
      setStatus("Switched to " + state.detail + " detail.");
    } else if (button.id === "vc-inspector-close") { closeInspector(); }
  });
  root.addEventListener("input", function (event) { if (event.target && event.target.id === "vc-search") { applyFilters(); } });
  root.addEventListener("keydown", function (event) {
    if (event.key === "Escape" && !inspector.hidden) { closeInspector(); return; }
    var node = event.target && event.target.closest ? event.target.closest(".vc-node") : null;
    if (node && (event.key === "Enter" || event.key === " ")) { event.preventDefault(); openInspector(node); }
  });
  svg.addEventListener("wheel", function (event) {
    event.preventDefault(); setZoom(state.zoom * (event.deltaY < 0 ? 1.08 : 0.92));
  }, {passive:false});
  svg.addEventListener("pointerdown", function (event) {
    if (event.button !== 0 || !event.target.closest || event.target.closest(".vc-node")) { return; }
    state.dragging = true; state.dragX = event.clientX; state.dragY = event.clientY;
    state.panStartX = state.panX; state.panStartY = state.panY;
    if (svg.setPointerCapture) { try { svg.setPointerCapture(event.pointerId); } catch (error) {} }
  });
  window.addEventListener("pointermove", function (event) {
    if (!state.dragging) { return; }
    state.panX = state.panStartX + event.clientX - state.dragX;
    state.panY = state.panStartY + event.clientY - state.dragY;
    applyTransform();
  });
  function endDrag() { state.dragging = false; }
  window.addEventListener("pointerup", endDrag);
  window.addEventListener("pointercancel", endDrag);
  applyFilters(); setStatus("Map ready. Select a node to inspect its connections.");
})();
"""

_STATUS_LABELS: Final[dict[str, str]] = {
    "pass": "Pass",
    "warn": "Warn",
    "needs_work": "Needs work",
}


def _render_flows(flows: tuple[RequestFlow, ...]) -> str:
    if not flows:
        return '<p class="vc-empty">No traced request flows.</p>'
    items: list[str] = []
    for flow in flows:
        route = f"{flow.method} {flow.path}".strip()
        risk = flow.risk.value if flow.risk is not None else "none"
        detail = route or "Request flow"
        items.append(
            f'<li><button type="button" class="vc-flow" '
            f'data-flow-id="{_e(flow.id)}" data-risk="{_e(risk)}">'
            f'<span class="vc-risk-{_e(risk)}">'
            f'{escape_text(risk.replace("_", " "))}</span> '
            f"{_e(detail)}"
            f'<span class="vc-flow-meta">{_e(flow.entry)} → {_e(flow.exit)}</span>'
            f"</button></li>"
        )
    return '<ul class="vc-list">' + "".join(items) + "</ul>"


def _render_reading_order(graph: RepoGraph) -> str:
    if not graph.reading_order:
        return '<p class="vc-empty">No reading order available.</p>'
    items: list[str] = []
    for step in graph.reading_order:
        reasons = "; ".join(_safe_text(reason) for reason in step.reasons)
        title = step.title or step.file or step.node_id
        items.append(
            f'<li><button type="button" class="vc-reading-step" '
            f'data-reading-node="{_e(step.node_id)}">'
            f"{step.rank}. {_e(title)}"
            f'<span class="vc-flow-meta">{_e(step.file)}'
            f'{" — " + escape_text(reasons) if reasons else ""}</span>'
            f"</button></li>"
        )
    return '<ol class="vc-list">' + "".join(items) + "</ol>"


def _render_scorecards(graph: RepoGraph) -> str:
    if not graph.lens_scorecards:
        return '<p class="vc-empty">No production lenses selected.</p>'
    cards: list[str] = []
    for card in graph.lens_scorecards:
        status = card.status.value
        label = _STATUS_LABELS.get(status, status.replace("_", " ").title())
        cards.append(
            f'<article class="vc-scorecard" data-lens="{_e(card.lens)}" '
            f'data-status="{_e(status)}">'
            f"<strong>{_e(card.title)}</strong>"
            f'<span class="vc-risk-{_e(status)}">{escape_text(label)}</span> '
            f"<span>{card.score}/100</span>"
            f"<p>{_e(card.rationale)}</p>"
            f"</article>"
        )
    return '<div class="vc-scorecards">' + "".join(cards) + "</div>"


def _render_inspector_initial(node: GraphNode | None) -> str:
    if node is None:
        return ""
    role = node.role_summary or node.kind.value.replace("_", " ").title()
    file_name = node.file or "Generated graph node"
    env_names = ", ".join(_safe_text(name) for name in node.env_reads)
    return (
        f'<span data-initial-inspector-node="{_e(node.id)}"></span>'
        f'<dt>Role</dt><dd data-inspector-role>{_e(role)}</dd>'
        f'<dt>File</dt><dd data-inspector-file>{_e(file_name)}</dd>'
        f'<dt>Callers</dt><dd data-inspector-callers>'
        "Select an incoming connection</dd>"
        f'<dt>Callees</dt><dd data-inspector-callees>'
        "Select an outgoing connection</dd>"
        f'<dt>Env</dt><dd data-inspector-env>{_e(env_names)}</dd>'
        f'<dt>External</dt><dd data-inspector-external></dd>'
    )


def _render_node_payload(
    graph: RepoGraph,
    selected_nodes: tuple[GraphNode, ...],
    selected_clusters: tuple[ClusterSummary, ...],
    selected_edges: tuple[GraphEdge, ...],
    selected_flows: tuple[RequestFlow, ...],
    selected_findings: list[dict[str, object]],
    lens_selection: tuple[str, ...],
) -> dict[str, object]:
    base = model_to_dict(graph)
    if not isinstance(base, dict):
        raise TypeError("RepoGraph must serialize to an object")
    base["nodes"] = [model_to_dict(node) for node in selected_nodes]
    base["edges"] = [model_to_dict(edge) for edge in selected_edges]
    base["clusters"] = [model_to_dict(cluster) for cluster in selected_clusters]
    base["flows"] = [model_to_dict(flow) for flow in selected_flows]
    payload = redact_payload(
        {
            "graph": base,
            "findings": selected_findings,
            "lenses": list(lens_selection),
        }
    )
    if not isinstance(payload, dict):
        raise TypeError("Map payload must serialize to an object")
    return payload


def _truncation_message(
    graph: RepoGraph,
    selected_nodes: tuple[GraphNode, ...],
    selected_clusters: tuple[ClusterSummary, ...],
    selected_edges: tuple[GraphEdge, ...],
    selected_flows: tuple[RequestFlow, ...],
    findings_truncated: bool,
) -> str:
    parts: list[str] = []
    if len(selected_nodes) < len(graph.nodes):
        parts.append(f"showing {len(selected_nodes)} of {len(graph.nodes)} nodes")
    if len(selected_clusters) < len(graph.clusters):
        parts.append(
            f"showing {len(selected_clusters)} of {len(graph.clusters)} clusters"
        )
    if len(selected_edges) < len(graph.edges):
        parts.append(f"showing {len(selected_edges)} of {len(graph.edges)} edges")
    if len(selected_flows) < len(graph.flows):
        parts.append(f"showing {len(selected_flows)} of {len(graph.flows)} flows")
    if findings_truncated:
        parts.append(
            f"findings are limited to {HTML_MAX_FINDINGS_PER_NODE} per node"
        )
    return "; ".join(parts)

