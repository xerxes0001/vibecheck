"""Map-specific CSS and interaction JavaScript."""

from __future__ import annotations

from typing import Final

from vibecheck.report._assets import clipboard_script, theme_script

MAP_STYLE: Final[str] = """
:root {
  --vc-client: #e8f1ff; --vc-api: #e7f8f1; --vc-logic: #f1edff; --vc-data: #fff5df;
  --vc-external: #fdeef4; --vc-infra: #edf1f5; --vc-risk-fix-now: #b42318;
  --vc-risk-fix-now-bg: #fee9e7; --vc-risk-fix-soon: #9a5b06; --vc-risk-fix-soon-bg: #fff3d9;
  --vc-risk-minor: #2557b8; --vc-shadow: 0 1px 2px rgba(15, 23, 42, .06), 0 4px 12px rgba(15, 23, 42, .06);
}
html[data-theme="dark"] {
  --vc-client: #142947; --vc-api: #113529; --vc-logic: #281f46; --vc-data: #3b2d14;
  --vc-external: #3a2030; --vc-infra: #202c39; --vc-risk-fix-now: #ff9c92;
  --vc-risk-fix-now-bg: #421f1d; --vc-risk-fix-soon: #ffd080; --vc-risk-fix-soon-bg: #3e2f16;
  --vc-risk-minor: #9fbcff; --vc-shadow: none;
}
@media (prefers-color-scheme: dark) {
  html:not([data-theme="light"]) {
    --vc-client: #142947; --vc-api: #113529; --vc-logic: #281f46; --vc-data: #3b2d14;
    --vc-external: #3a2030; --vc-infra: #202c39; --vc-risk-fix-now: #ff9c92;
    --vc-risk-fix-now-bg: #421f1d; --vc-risk-fix-soon: #ffd080; --vc-risk-fix-soon-bg: #3e2f16;
    --vc-risk-minor: #9fbcff; --vc-shadow: none;
  }
}
body { overflow-x: hidden; font-size: 15px; line-height: 1.45; }
button { min-height: 40px; padding: 7px 11px; border: 1px solid var(--vc-border); border-radius: 8px; background: var(--vc-panel-alt); cursor: pointer; }
button:hover { border-color: var(--vc-accent); }
.vc-shell { width: min(100%, 1440px); margin: 0 auto; padding: 18px; }
.vc-header { display: flex; gap: 16px; align-items: flex-start; justify-content: space-between; flex-wrap: wrap; margin-bottom: 12px; }
.vc-header h1 { margin: 0 0 4px; font-size: 25px; line-height: 1.2; }
.vc-subtitle { margin: 0; color: var(--vc-muted); font-size: 13px; }
.vc-toolbar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; padding: 10px; border: 1px solid var(--vc-border); border-radius: 12px; background: var(--vc-panel); box-shadow: var(--vc-shadow); margin-bottom: 12px; }
.vc-toolbar label { font-size: 13px; font-weight: 700; }
.vc-search { flex: 1 1 210px; min-width: 0; max-width: 360px; }
.vc-search input { width: 100%; min-height: 40px; border: 1px solid var(--vc-border); border-radius: 8px; padding: 7px 10px; background: var(--vc-panel-alt); }
.vc-pill { min-height: 34px; padding: 5px 9px; border-radius: 999px; font-size: 12px; }
.vc-pill[aria-pressed="true"] { border-color: var(--vc-accent); background: var(--vc-accent-soft); font-weight: 700; }
.vc-pill-group { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
.vc-status-row { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px; margin: 0 0 10px; color: var(--vc-muted); font-size: 13px; }
.vc-status-row p { margin: 0; }
.vc-grid { display: grid; grid-template-columns: minmax(0, 1fr) 360px; gap: 14px; }
.vc-panel { min-width: 0; border: 1px solid var(--vc-border); border-radius: 12px; background: var(--vc-panel); box-shadow: var(--vc-shadow); padding: 13px; }
.vc-panel h2 { font-size: 15px; margin: 0 0 8px; }
.vc-board { padding: 8px; overflow: hidden; }
.vc-board-scroll { width: 100%; overflow: auto; max-height: 68vh; }
#vc-svg { display: block; width: 100%; min-width: 900px; height: auto; }
.vc-lane-header { font-size: 12px; font-weight: 800; fill: var(--vc-text); }
.vc-node { cursor: pointer; }
.vc-node > rect.vc-card { fill: var(--vc-panel); stroke: var(--vc-border); stroke-width: 1.5; transition: filter .15s ease, opacity .15s ease; }
.vc-node:hover > rect.vc-card { filter: brightness(.98); stroke: var(--vc-accent); }
.vc-node[data-risk="fix_now"] > rect.vc-card { stroke: var(--vc-risk-fix-now); stroke-width: 2.5; }
.vc-node[data-risk="fix_soon"] > rect.vc-card { stroke: var(--vc-risk-fix-soon); stroke-width: 2.5; }
@media (prefers-reduced-motion: no-preference) {
  .vc-node[data-risk="fix_now"] > rect.vc-card { animation: vc-pulse 2.2s ease-in-out infinite; }
}
@keyframes vc-pulse { 0%, 100% { filter: drop-shadow(0 0 0 rgba(180, 35, 24, 0)); } 50% { filter: drop-shadow(0 0 5px rgba(180, 35, 24, .55)); } }
.vc-node.vc-cluster > rect.vc-card { stroke-dasharray: 5 3; }
.vc-node-label { font-size: 12px; font-weight: 700; fill: var(--vc-text); }
.vc-node-file { font-size: 10px; fill: var(--vc-muted); }
.vc-edge { fill: none; stroke: #8391a4; stroke-width: 1.4; opacity: .55; }
.vc-edge[data-confidence="low"] { stroke-dasharray: 5 4; }
.vc-edge[data-confidence="medium"] { stroke-dasharray: 3 3; }
.vc-edge.is-trace { stroke: var(--vc-accent); stroke-width: 2.6; opacity: 1; }
.vc-edge.is-dimmed { opacity: .08; }
.vc-node.is-trace > rect.vc-card { stroke: var(--vc-accent); stroke-width: 3; }
.vc-node.is-dimmed { opacity: .2; }
.is-hidden { display: none !important; }
.vc-sidebar { display: grid; gap: 14px; align-content: start; min-width: 0; }
.vc-list { list-style: none; margin: 0; padding: 0; display: grid; gap: 7px; }
.vc-list button { width: 100%; text-align: left; }
.vc-flow-meta { display: block; color: var(--vc-muted); font-size: 12px; }
.vc-scorecards { display: grid; gap: 7px; }
.vc-scorecard { border: 1px solid var(--vc-border); border-left: 4px solid var(--vc-accent); border-radius: 8px; padding: 8px 10px; background: var(--vc-panel-alt); }
.vc-scorecard[data-status="pass"] { border-left-color: var(--vc-ok); }
.vc-scorecard[data-status="warn"] { border-left-color: var(--vc-risk-fix-soon); }
.vc-scorecard[data-status="needs_work"] { border-left-color: var(--vc-risk-fix-now); }
.vc-scorecard strong { display: inline-block; margin-right: 5px; }
.vc-scorecard p { margin: 3px 0 0; color: var(--vc-muted); font-size: 12px; }
.vc-empty { color: var(--vc-muted); font-size: 13px; margin: 0; }
.vc-inspector { position: sticky; top: 12px; }
.vc-inspector[hidden] { display: none; }
.vc-inspector h2 { padding-right: 36px; }
.vc-close { float: right; min-height: 32px; padding: 3px 8px; }
.vc-inspector dl { display: grid; grid-template-columns: 78px minmax(0, 1fr); gap: 6px 10px; margin: 8px 0; }
.vc-inspector dt { color: var(--vc-muted); font-size: 12px; font-weight: 700; }
.vc-inspector dd { margin: 0; min-width: 0; overflow-wrap: anywhere; font-size: 13px; }
.vc-inspector-section { margin-top: 11px; }
.vc-inspector-section h3 { font-size: 12px; text-transform: uppercase; letter-spacing: .04em; color: var(--vc-muted); margin: 0 0 5px; }
.vc-inspector-section ul { margin: 0; padding-left: 18px; }
.vc-copy-fix { width: 100%; margin-top: 12px; }
.vc-risk-fix_now { color: var(--vc-risk-fix-now); font-weight: 700; }
.vc-risk-fix_soon { color: var(--vc-risk-fix-soon); font-weight: 700; }
.vc-risk-minor { color: var(--vc-risk-minor); font-weight: 700; }
#vc-truncation { color: var(--vc-risk-fix-soon); }
.vc-skip { position: absolute; left: -9999px; top: 0; background: var(--vc-panel); padding: 8px 12px; z-index: 20; }
.vc-skip:focus { left: 8px; top: 8px; }
@media (max-width: 720px) {
  .vc-shell { padding: 10px; } .vc-header h1 { font-size: 21px; }
  .vc-grid { grid-template-columns: minmax(0, 1fr); } .vc-sidebar { grid-template-columns: minmax(0, 1fr); }
  .vc-toolbar { align-items: stretch; } .vc-toolbar > * { flex: 1 1 auto; }
  .vc-search { max-width: none; flex-basis: 100%; } .vc-board-scroll { max-height: 58vh; }
  #vc-svg { min-width: 840px; } .vc-inspector { position: static; }
}
@media (prefers-reduced-motion: reduce) { * { scroll-behavior: auto !important; transition: none !important; animation: none !important; } }
"""

MAP_SCRIPT: Final[str] = """
(function () {
  "use strict";
  var root = document.getElementById("vc-map-root");
  var svg = document.getElementById("vc-svg");
  var canvas = document.getElementById("vc-canvas");
  var statusNode = document.getElementById("vc-status");
  var inspector = document.getElementById("vc-inspector");
  var dataNode = document.getElementById("vc-map-data");
  if (!root || !svg || !canvas || !dataNode) { return; }
  var payload = JSON.parse(dataNode.textContent || "{}");
  var graph = payload.graph || { nodes: [], edges: [], clusters: [], flows: [] };
  var allFindings = payload.findings || [];
  var layers = ["client", "api", "logic", "data", "external", "infra"];
  var layerLabels = {client:"Client / UI", api:"API & Routes", logic:"Logic & Services",
    data:"Data / Env / Models", external:"External Services", infra:"Infrastructure"};
  var nodeById = {}, clusterById = {};

  graph.nodes.forEach(function (node) { nodeById[node.id] = node; });
  graph.clusters.forEach(function (cluster) { clusterById[cluster.id] = cluster; });
  var state = {detail: root.dataset.detailEffective || "full", selectedId: null, zoom: 1,
    panX: 0, panY: 0, dragging: false, dragX: 0, dragY: 0, panStartX: 0, panStartY: 0};

  function setStatus(message) { if (statusNode) { statusNode.textContent = String(message || ""); } }
  function clear(node) { while (node && node.firstChild) { node.removeChild(node.firstChild); } }
  function svgEl(name, attrs) {
    var ns = ["http:", "", "www.w3.org", "2000", "svg"].join("/");
    var element = document.createElementNS(ns, name);
    Object.keys(attrs || {}).forEach(function (key) { element.setAttribute(key, String(attrs[key])); });
    return element;
  }
  function textEl(name, attrs, value) {
    var element = svgEl(name, attrs);
    element.textContent = String(value == null ? "" : value);
    return element;
  }
  function riskOf(item) { return item && item.max_severity ? item.max_severity : "none"; }
  function layerRank(layer) { var i = layers.indexOf(layer); return i < 0 ? layers.length : i; }
  function nodeView(node) {
    return {id:node.id, kind:node.kind, layer:node.layer, label:node.label || node.file || node.id,
      file:node.file || "Generated graph node", risk:riskOf(node), cluster:node.cluster || "",
      clusterId:"", count:0};
  }
  function clusterView(cluster) {
    var members = (cluster.members || []).filter(function (id) { return nodeById[id]; });
    var counts = {};
    members.forEach(function (node) { counts[node.layer] = (counts[node.layer] || 0) + 1; });
    var best = "logic", score = -1;
    Object.keys(counts).forEach(function (layer) {
      if (counts[layer] > score || (counts[layer] === score && layerRank(layer) < layerRank(best))) {
        best = layer; score = counts[layer];
      }
    });
    return {id:cluster.id, kind:"cluster", layer:best, label:cluster.label || cluster.id,
      file:(cluster.file_count || members.length) + " file(s)", risk:riskOf(cluster),
      cluster:cluster.id, clusterId:cluster.id, count:cluster.node_count || members.length};
  }
  function clusterForNode(id) {
    for (var i = 0; i < graph.clusters.length; i += 1) {
      if ((graph.clusters[i].members || []).indexOf(id) >= 0) { return graph.clusters[i].id; }
    }
    return "cluster:other";
  }
  function layout(viewNodes) {
    var lanes = {}, positions = {}, maxRows = 0;
    layers.forEach(function (layer) { lanes[layer] = []; });
    viewNodes.forEach(function (node) {
      lanes[layers.indexOf(node.layer) >= 0 ? node.layer : "logic"].push(node);
    });
    layers.forEach(function (layer, index) {
      maxRows = Math.max(maxRows, lanes[layer].length);
      lanes[layer].forEach(function (node, row) {
        positions[node.id] = {x:26 + index * 235, y:78 + row * 68};
      });
    });
    return {lanes:lanes, positions:positions, height:Math.max(460, 126 + maxRows * 68)};
  }
  function aggregateEdges(viewClusters) {
    var mapping = {}, seen = {}, result = [];
    viewClusters.forEach(function (cluster) {
      (cluster.members || []).forEach(function (id) { mapping[id] = cluster.id; });
    });
    graph.edges.forEach(function (edge) {
      var source = mapping[edge.source] || clusterForNode(edge.source);
      var target = mapping[edge.target] || clusterForNode(edge.target);
      if (!nodeById[edge.source] || !nodeById[edge.target] || source === target) { return; }
      var key = source + "|" + edge.kind + "|" + target;
      if (!seen[key]) {
        seen[key] = true;
        result.push({id:"cluster-edge:" + key, source:source, target:target, kind:edge.kind,
          confidence:edge.confidence || "medium", label:edge.label || ""});
      }
    });
    return result.slice(0, 600);
  }
  function edgeD(from, to) {
    var x1 = from.x + 210, y1 = from.y + 28, x2 = to.x, y2 = to.y + 28, mid = Math.round((x1 + x2) / 2);
    return "M " + x1 + " " + y1 + " C " + mid + " " + y1 + ", " + mid + " " + y2 + ", " + x2 + " " + y2;
  }
  function nodeElement(node, point) {
    var attrs = {"class":"vc-node" + (node.clusterId ? " vc-cluster" : ""), "data-node-id":node.id,
      "data-kind":node.kind, "data-layer":node.layer, "data-risk":node.risk,
      "data-cluster":node.cluster, "tabindex":"0", "role":"button",
      "aria-label":node.label + ". " + node.file + ". " + node.layer + " layer. risk " + node.risk + ".",
      "transform":"translate(" + point.x + " " + point.y + ")"};
    if (node.clusterId) { attrs["data-cluster-id"] = node.clusterId; }
    var group = svgEl("g", attrs);
    group.appendChild(svgEl("rect", {"class":"vc-card", width:"210", height:"56", rx:"10"}));
    group.appendChild(svgEl("rect", {width:"5", height:"56", rx:"3", fill:"var(--vc-" + node.layer + ")"}));
    group.appendChild(textEl("text", {"class":"vc-node-label", x:"13", y:"23"}, String(node.label).slice(0, 42)));
    group.appendChild(textEl("text", {"class":"vc-node-file", x:"13", y:"42"}, String(node.file).slice(0, 46)));
    return group;
  }
  function renderView(mode, drilldown) {
    var nodes = [], edges = [], selectedClusters = [];
    if (mode === "clustered") {
      selectedClusters = graph.clusters.slice(0, 60);
      if (!selectedClusters.length && graph.nodes.length) {
        selectedClusters = [{id:"cluster:other", label:"Other", node_count:graph.nodes.length,
          file_count:graph.nodes.length, members:graph.nodes.map(function (node) { return node.id; })}];
      }
      nodes = selectedClusters.map(clusterView);
      edges = aggregateEdges(selectedClusters);
    } else {
      var cluster = drilldown ? clusterById[drilldown] : null;
      var members = cluster ? (cluster.members || []) : null;
      graph.nodes.forEach(function (node) { if (!members || members.indexOf(node.id) >= 0) { nodes.push(nodeView(node)); } });
      var visible = {};
      nodes.forEach(function (node) { visible[node.id] = true; });
      edges = graph.edges.filter(function (edge) { return visible[edge.source] && visible[edge.target]; }).slice(0, 600);
    }
    state.detail = mode;
    root.dataset.detail = mode;
    root.dataset.detailEffective = mode;
    var toggle = document.getElementById("vc-btn-detail-toggle");
    if (toggle) { toggle.setAttribute("aria-pressed", mode === "clustered" ? "true" : "false"); }
    var placed = layout(nodes);
    clear(canvas);
    svg.setAttribute("viewBox", "0 0 1440 " + placed.height);
    edges.forEach(function (edge) {
      var source = placed.positions[edge.source], target = placed.positions[edge.target];
      if (!source || !target) { return; }
      canvas.appendChild(svgEl("path", {"class":"vc-edge", d:edgeD(source, target), "data-edge-id":edge.id,
        "data-source":edge.source, "data-target":edge.target, "data-kind":edge.kind,
        "data-confidence":edge.confidence || "medium"}));
    });
    layers.forEach(function (layer, index) {
      var lane = svgEl("g", {id:"vc-lane-" + layer, "class":"vc-lane", "data-layer":layer});
      lane.appendChild(svgEl("rect", {x:String(26 + index * 235), y:"12", width:"210",
        height:"46", rx:"10", fill:"var(--vc-" + layer + ")", stroke:"var(--vc-border)"}));
      lane.appendChild(textEl("text", {"class":"vc-lane-header", x:String(38 + index * 235), y:"40"}, layerLabels[layer]));
      placed.lanes[layer].forEach(function (node) { lane.appendChild(nodeElement(node, placed.positions[node.id])); });
      canvas.appendChild(lane);
    });
    state.selectedId = null;
    applyTransform();
    applyFilters();
  }
  function applyTransform() {
    canvas.setAttribute("transform", "translate(" + state.panX + " " + state.panY + ") scale(" + state.zoom + ")");
  }
  function setZoom(value) { state.zoom = Math.max(0.5, Math.min(2.5, value)); applyTransform(); }
  function applyFilters() {
    var search = document.getElementById("vc-search");
    var query = search ? search.value.trim().toLowerCase() : "";
    var layerFilter = {}, riskFilter = {}, visible = {}, count = 0;
    Array.prototype.forEach.call(document.querySelectorAll("[data-filter-layer]"), function (button) {
      layerFilter[button.getAttribute("data-filter-layer")] = button.getAttribute("aria-pressed") === "true";
    });
    Array.prototype.forEach.call(document.querySelectorAll("[data-filter-risk]"), function (button) {
      riskFilter[button.getAttribute("data-filter-risk")] = button.getAttribute("aria-pressed") === "true";
    });
    Array.prototype.forEach.call(svg.querySelectorAll(".vc-node"), function (node) {
      var text = (node.getAttribute("aria-label") || "") + " " + (node.textContent || "");
      var layer = node.getAttribute("data-layer") || "", risk = node.getAttribute("data-risk") || "none";
      var show = (!query || text.toLowerCase().indexOf(query) >= 0) && layerFilter[layer] !== false &&
        (risk === "none" || riskFilter[risk] !== false);
      node.classList.toggle("is-hidden", !show);
      if (show) { count += 1; visible[node.getAttribute("data-node-id")] = true; }
    });
    Array.prototype.forEach.call(svg.querySelectorAll(".vc-edge"), function (edge) {
      edge.classList.toggle("is-hidden", !(visible[edge.getAttribute("data-source")] && visible[edge.getAttribute("data-target")]));
    });
    if (query) { setStatus(count + " node" + (count === 1 ? "" : "s") + " match your search."); }
  }
  function traceFrom(startId) {
    var outgoing = {}, incoming = {}, trace = {}, queue = [startId];
    Array.prototype.forEach.call(svg.querySelectorAll(".vc-edge"), function (edge) {
      var source = edge.getAttribute("data-source"), target = edge.getAttribute("data-target");
      (outgoing[source] = outgoing[source] || []).push(target);
      (incoming[target] = incoming[target] || []).push(source);
    });
    trace[startId] = true;
    while (queue.length) {
      var current = queue.shift();
      (outgoing[current] || []).concat(incoming[current] || []).forEach(function (next) {
        if (!trace[next]) { trace[next] = true; queue.push(next); }
      });
    }
    return trace;
  }
  function highlight(startId) {
    var trace = traceFrom(startId);
    Array.prototype.forEach.call(svg.querySelectorAll(".vc-node, .vc-edge"), function (node) {
      node.classList.remove("is-trace", "is-dimmed");
    });
    Array.prototype.forEach.call(svg.querySelectorAll(".vc-node"), function (node) {
      node.classList.add(trace[node.getAttribute("data-node-id")] ? "is-trace" : "is-dimmed");
    });
    Array.prototype.forEach.call(svg.querySelectorAll(".vc-edge"), function (edge) {
      var on = trace[edge.getAttribute("data-source")] && trace[edge.getAttribute("data-target")];
      edge.classList.add(on ? "is-trace" : "is-dimmed");
    });
  }
  function labelFor(id) { var node = nodeById[id]; return node ? (node.label || node.file || node.id) : id; }
  function findingsFor(node) {
    var byId = {}, selected = [], seen = {};
    allFindings.forEach(function (finding) { byId[finding.id] = finding; });
    (node.finding_ids || []).forEach(function (id) {
      if (byId[id] && !seen[id]) { seen[id] = true; selected.push(byId[id]); }
    });
    allFindings.forEach(function (finding) {
      if (finding.file === node.file && !seen[finding.id]) { seen[finding.id] = true; selected.push(finding); }
    });
    return selected.slice(0, 8);
  }
"""


def rendered_map_script() -> str:
    from vibecheck.report._map_sections import MAP_INTERACTION_SCRIPT

    return (
        theme_script(toggle_selector="#vc-btn-theme")
        + clipboard_script(status_element_id="vc-status")
        + MAP_SCRIPT
        + MAP_INTERACTION_SCRIPT
    )
