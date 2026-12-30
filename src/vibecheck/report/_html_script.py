"""Layout CSS and interactive filtering script for scan/verify HTML report."""

from __future__ import annotations

from typing import Final

from vibecheck.report._assets import clipboard_script, theme_script

HTML_STYLE: Final[str] = """
:root {
  --shadow: 0 1px 2px rgba(15, 23, 42, .06), 0 1px 3px rgba(15, 23, 42, .08);
  --radius: 12px;
}
html[data-theme="dark"] { --shadow: none; }
body { padding: 28px 18px 64px; }
.wrap { max-width: 960px; margin: 0 auto; }
.hero { display: flex; gap: 16px; align-items: flex-start; justify-content: space-between;
        flex-wrap: wrap; margin-bottom: 20px; }
h1 { font-size: 27px; line-height: 1.2; margin: 0 0 6px; letter-spacing: -.01em; }
h2 { font-size: 18px; margin: 0 0 12px; }
h3 { font-size: 17px; line-height: 1.3; margin: 8px 0 4px; }
p { margin: 0 0 10px; }
.sub { color: var(--muted); font-size: 14px; margin: 0; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; }
.card { background: var(--panel); border: 1px solid var(--border); border-radius: var(--radius);
        padding: 18px 20px; margin: 0 0 16px; box-shadow: var(--shadow); }
.banner { border: 1px solid var(--border); border-radius: var(--radius); padding: 18px 20px;
          margin: 0 0 16px; }
.banner--ready { background: var(--ok-bg); border-color: var(--ok-border); }
.banner--caution { background: var(--caution-bg); border-color: var(--caution-border); }
.banner--danger { background: var(--danger-bg); border-color: var(--danger-border); }
.banner-label { font-size: 21px; font-weight: 800; letter-spacing: .01em; margin: 0 0 6px; }
.banner--ready .banner-label { color: var(--ok); }
.banner--caution .banner-label { color: var(--caution); }
.banner--danger .banner-label { color: var(--danger); }
.banner-reasons { margin: 6px 0 0; padding-left: 20px; }
.banner-note { margin: 10px 0 0; color: var(--muted); font-size: 14px; }
.tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
         gap: 12px; margin: 0 0 16px; }
.tile { border: 1px solid var(--border); border-radius: var(--radius); padding: 14px 16px;
        background: var(--panel); box-shadow: var(--shadow); }
.tile .n { font-size: 30px; font-weight: 800; line-height: 1; }
.tile .k { font-size: 14px; font-weight: 700; margin-top: 6px; }
.tile .d { font-size: 12px; color: var(--muted); margin-top: 3px; }
.tile--fix_now, .tile--cheated { border-color: var(--danger-border); background: var(--danger-bg); }
.tile--fix_soon, .tile--still_open { border-color: var(--caution-border); background: var(--caution-bg); }
.tile--minor, .tile--new { border-color: var(--info-border); background: var(--info-bg); }
.tile--fixed { border-color: var(--ok-border); background: var(--ok-bg); }
table { width: 100%; border-collapse: collapse; font-size: 14px; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border);
         vertical-align: top; }
th { color: var(--muted); font-weight: 600; }
.incomplete-note { margin: 12px 0 0; color: var(--danger); font-size: 14px; }
.incomplete-note ul { margin: 6px 0 0; padding-left: 20px; }
.controls { background: var(--panel); border: 1px solid var(--border); border-radius: var(--radius);
            padding: 16px 18px; margin: 0 0 18px; box-shadow: var(--shadow); }
.control-row { display: flex; gap: 10px; flex-wrap: wrap; align-items: center;
               margin-bottom: 10px; }
.control-row:last-child { margin-bottom: 0; }
.search-label { font-size: 13px; font-weight: 700; }
input[type="search"] { flex: 1 1 260px; min-width: 200px; font: inherit; font-size: 14px;
                       padding: 9px 12px; border-radius: 8px; border: 1px solid var(--border);
                       background: var(--panel-alt); color: var(--text); }
.pill-group { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
.pill-group-label { font-size: 12px; text-transform: uppercase; letter-spacing: .05em;
                    color: var(--muted); font-weight: 700; margin-right: 2px; }
button { font-size: 14px; padding: 8px 13px; border-radius: 8px; cursor: pointer;
         border: 1px solid var(--border); background: var(--panel-alt); color: var(--text); }
button:hover { border-color: var(--accent); }
.pill[aria-pressed="true"] { background: var(--accent-soft); border-color: var(--accent);
                             font-weight: 700; }
.result-summary { margin: 8px 0 0; color: var(--muted); font-size: 13px; }
.group { margin: 0 0 18px; }
.group-title { font-size: 17px; margin: 20px 0 10px; }
.finding { border-left: 5px solid var(--border); }
.finding--fix_now, .finding--CHEATED { border-left-color: var(--danger); }
.finding--fix_soon, .finding--STILL_OPEN { border-left-color: var(--caution); }
.finding--minor, .finding--NEW { border-left-color: var(--accent); }
.finding--FIXED { border-left-color: var(--ok); }
.finding-head { margin-bottom: 6px; }
.badges { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
.badge { display: inline-block; font-size: 11px; font-weight: 800; letter-spacing: .04em;
         text-transform: uppercase; padding: 3px 8px; border-radius: 999px;
         border: 1px solid var(--border); background: var(--panel-alt); }
.badge--fix_now, .badge--CHEATED { color: var(--danger); border-color: var(--danger-border);
                                   background: var(--danger-bg); }
.badge--fix_soon, .badge--STILL_OPEN { color: var(--caution); border-color: var(--caution-border);
                                      background: var(--caution-bg); }
.badge--minor, .badge--NEW { color: var(--accent); border-color: var(--info-border);
                             background: var(--info-bg); }
.badge--FIXED { color: var(--ok); border-color: var(--ok-border); background: var(--ok-bg); }
.where { color: var(--muted); font-size: 13px; }
.finding-id { color: var(--muted); font-size: 11px; }
.label { font-size: 11px; text-transform: uppercase; letter-spacing: .06em; color: var(--muted);
         margin: 14px 0 4px; font-weight: 800; }
.code, .hidden-fix { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
                     font-size: 13px; background: var(--code-bg); padding: 10px 12px;
                     border-radius: 8px; overflow-x: auto; white-space: pre-wrap;
                     word-break: break-word; margin: 0; }
.hidden-fix { display: none; }
.actions { margin-top: 14px; }
.copy-btn { font-weight: 600; }
.evidence ul, .glossary ul { margin: 0; padding-left: 20px; }
.evidence li { margin-bottom: 8px; }
.empty { text-align: left; }
footer { color: var(--muted); font-size: 13px; margin-top: 28px; }
.sr-only { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px;
           overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0; }
@media (max-width: 640px) {
  body { padding: 18px 12px 48px; }
  .card, .controls, .banner { padding: 14px; }
  .hero { flex-direction: column; }
}
@media print {
  .card, .controls, .tile, .banner { box-shadow: none; }
  #theme-toggle, #copy-all, .copy-btn, .controls { display: none; }
}
"""

FILTER_SCRIPT: Final[str] = """
(function () {
  "use strict";
  var findings = document.getElementById("findings");
  var cards = findings ? Array.prototype.slice.call(findings.querySelectorAll(".finding")) : [];
  var search = document.getElementById("search");
  var summary = document.getElementById("result-summary");
  var noMatches = document.getElementById("no-matches");
  var state = { severity: "all", confidence: "all", category: "all", query: "", view: "priority" };

  function cardMatches(card) {
    if (state.severity !== "all" && card.getAttribute("data-severity") !== state.severity) {
      return false;
    }
    if (state.confidence !== "all" && card.getAttribute("data-confidence") !== state.confidence) {
      return false;
    }
    if (state.category !== "all" && card.getAttribute("data-category") !== state.category) {
      return false;
    }
    if (state.query && card.textContent.toLowerCase().indexOf(state.query) === -1) {
      return false;
    }
    return true;
  }

  function groupKey(card) {
    if (state.view === "file") {
      return card.getAttribute("data-file") || "No file";
    }
    return card.getAttribute("data-priority") || "other";
  }

  function groupLabel(card, key) {
    if (state.view === "file") {
      return key;
    }
    return card.getAttribute("data-priority-label") || key;
  }

  function rebuildGroups() {
    if (!findings || cards.length === 0) {
      return;
    }
    var oldGroups = findings.querySelectorAll(".group");
    Array.prototype.forEach.call(oldGroups, function (group) {
      group.parentNode.removeChild(group);
    });
    var order = [];
    var groups = {};
    cards.forEach(function (card) {
      var key = groupKey(card);
      if (!groups[key]) {
        groups[key] = { label: groupLabel(card, key), cards: [] };
        order.push(key);
      }
      groups[key].cards.push(card);
    });
    if (state.view === "file") {
      order.sort(function (left, right) { return left.localeCompare(right); });
    }
    order.forEach(function (key) {
      var entry = groups[key];
      var visible = 0;
      var list = document.createElement("div");
      list.className = "cards";
      entry.cards.forEach(function (card) {
        if (!card.hidden) { visible += 1; }
        list.appendChild(card);
      });
      var section = document.createElement("section");
      section.className = "group";
      section.setAttribute("data-group-key", key);
      var heading = document.createElement("h2");
      heading.className = "group-title";
      heading.textContent = entry.label + " (" + visible + ")";
      section.appendChild(heading);
      section.appendChild(list);
      section.hidden = visible === 0;
      findings.appendChild(section);
    });
  }

  function render() {
    var shown = 0;
    cards.forEach(function (card) {
      var match = cardMatches(card);
      card.hidden = !match;
      if (match) { shown += 1; }
    });
    rebuildGroups();
    if (summary) {
      summary.textContent = "Showing " + shown + " of " + cards.length + " findings";
    }
    if (noMatches) {
      noMatches.hidden = shown !== 0 || cards.length === 0;
    }
  }

  if (findings && cards.length > 0) {
    var pillGroups = document.querySelectorAll("[data-filter-group]");
    Array.prototype.forEach.call(pillGroups, function (group) {
      group.addEventListener("click", function (event) {
        var button = event.target && event.target.closest
          ? event.target.closest("button[data-filter-value]") : null;
        if (!button) { return; }
        var name = group.getAttribute("data-filter-group");
        if (!name) { return; }
        state[name] = button.getAttribute("data-filter-value");
        var buttons = group.querySelectorAll("button[data-filter-value]");
        Array.prototype.forEach.call(buttons, function (item) {
          item.setAttribute("aria-pressed", item === button ? "true" : "false");
        });
        render();
      });
    });

    var viewButtons = document.querySelectorAll("[data-view]");
    Array.prototype.forEach.call(viewButtons, function (button) {
      button.addEventListener("click", function () {
        state.view = button.getAttribute("data-view") || "priority";
        Array.prototype.forEach.call(viewButtons, function (item) {
          item.setAttribute("aria-pressed", item === button ? "true" : "false");
        });
        render();
      });
    });

    if (search) {
      search.addEventListener("input", function () {
        state.query = search.value.trim().toLowerCase();
        render();
      });
    }
    render();
  }
})();
"""


def rendered_script() -> str:
    return (
        FILTER_SCRIPT
        + theme_script(toggle_selector="#theme-toggle")
        + clipboard_script(status_element_id="copy-status")
    )
