"""CSS and interactive script assets for the HTML study deck."""

from __future__ import annotations

import json

BRIEF_EXTRA_CSS = """
.vc-shell { max-width: 1180px; margin: 0 auto; padding: 24px 18px 56px; }
.vc-header { display: flex; flex-wrap: wrap; gap: 12px; align-items: flex-start; justify-content: space-between; }
.vc-header h1 { margin: 0 0 4px; font-size: clamp(1.5rem, 3vw, 2.1rem); }
.vc-muted { color: var(--muted); }
.vc-meta { margin: 0; color: var(--muted); }
.vc-tabs { display: flex; flex-wrap: wrap; gap: 6px; margin: 20px 0 0; border-bottom: 1px solid var(--border); padding-bottom: 8px; }
.vc-tab, .vc-btn { border: 1px solid var(--border); background: var(--panel); color: var(--text); border-radius: 8px; padding: 8px 12px; cursor: pointer; }
.vc-tab[aria-selected="true"] { background: var(--accent-soft); border-color: var(--accent); color: var(--text); font-weight: 650; }
.vc-panel { padding: 8px 0 24px; }
.vc-section { margin: 22px 0; }
.vc-section h2 { font-size: 1.25rem; }
.vc-card-list { display: grid; gap: 14px; }
.vc-flow-card, .vc-flashcard, .vc-scorecard, .vc-ai-section, .vc-readiness, .vc-fix-prompt-box {
  background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 14px;
}
.vc-card-head { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; justify-content: space-between; }
.vc-card-head h4 { margin: 0; }
.vc-overview-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; }
.vc-overview-grid > div { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 12px; min-width: 0; }
.vc-overview-grid h4 { margin: 0 0 6px; }
.vc-chip-list { list-style: none; padding: 0; margin: 0; display: flex; flex-wrap: wrap; gap: 6px; }
.vc-chip-list li { background: var(--code-bg); border-radius: 999px; padding: 3px 9px; overflow-wrap: anywhere; }
.vc-badge { display: inline-block; background: var(--code-bg); border: 1px solid var(--border); border-radius: 999px; padding: 2px 8px; font-size: .82rem; }
.vc-risk-fix_now { color: var(--danger); background: var(--danger-bg); border-color: var(--danger-border); }
.vc-risk-fix_soon { color: var(--caution); background: var(--caution-bg); border-color: var(--caution-border); }
.vc-pitch { font-size: 1.08rem; }
.vc-flow-steps { padding-left: 1.4rem; }
.vc-tour-list { list-style: none; padding: 0; display: grid; gap: 12px; }
.vc-tour-item { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 12px; overflow-wrap: anywhere; }
.vc-tour-item:has(.vc-tour-check:checked) { border-color: var(--ok-border); background: var(--ok-bg); }
.vc-tour-label { display: flex; gap: 8px; align-items: flex-start; cursor: pointer; }
.vc-tour-details { margin: 8px 0 0; padding-left: 1.3rem; }
.vc-tour-controls { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
.vc-progress { flex: 1 1 180px; min-width: 140px; height: 10px; background: var(--code-bg); border: 1px solid var(--border); border-radius: 999px; overflow: hidden; }
.vc-progress-fill { display: block; width: 0; height: 100%; background: var(--accent); transition: width .18s ease; }
.vc-filters { display: flex; flex-wrap: wrap; gap: 12px; align-items: end; margin-bottom: 12px; }
.vc-filters label { display: grid; gap: 4px; color: var(--muted); }
.vc-filters select { background: var(--panel); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 6px 8px; }
.vc-question { font-size: 1.05rem; font-weight: 650; overflow-wrap: anywhere; }
.vc-refs { padding-left: 1.2rem; }
.vc-answer { margin-top: 12px; border-top: 1px solid var(--border); padding-top: 10px; overflow-wrap: anywhere; }
.vc-rating { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-top: 10px; }
.vc-scorecard-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; }
.vc-scorecard h4 { margin: 0 0 4px; }
.vc-score-value { font-size: 1.4rem; font-weight: 700; margin: 0; }
.vc-readiness { border-left: 4px solid var(--caution); }
.vc-warning { color: var(--danger); background: var(--danger-bg); border: 1px solid var(--danger-border); border-radius: 10px; padding: 10px; }
.vc-code { background: var(--code-bg); border-radius: 4px; padding: 1px 5px; overflow-wrap: anywhere; }
.vc-code-block { white-space: pre-wrap; overflow-wrap: anywhere; background: var(--code-bg); border-radius: 8px; padding: 12px; }
.vc-error-banner { color: var(--danger); background: var(--danger-bg); border: 1px solid var(--danger-border); border-radius: 10px; padding: 10px; }
@media (max-width: 720px) {
  .vc-shell { padding: 14px 10px 40px; }
  .vc-tabs { overflow-x: auto; flex-wrap: nowrap; }
  .vc-tab { white-space: nowrap; }
  .vc-overview-grid { grid-template-columns: 1fr; }
}
@media print { .vc-tabs, .vc-btn, #vc-theme-toggle { display: none !important; } .vc-panel[hidden] { display: block !important; } }
"""


def brief_deck_script(tour_key: str) -> str:
    key_literal = json.dumps(f"vibecheck-brief-tour:{tour_key}")
    return f"""
(function () {{
  "use strict";
  var tabs = Array.prototype.slice.call(document.querySelectorAll("#vc-tabs [role=tab]"));
  function activate(tab, focus) {{
    tabs.forEach(function (item) {{
      var selected = item === tab;
      item.setAttribute("aria-selected", selected ? "true" : "false");
      item.tabIndex = selected ? 0 : -1;
      var panel = document.getElementById(item.getAttribute("aria-controls"));
      if (panel) {{ panel.hidden = !selected; }}
    }});
    if (focus) {{ tab.focus(); }}
  }}
  tabs.forEach(function (tab, index) {{
    tab.addEventListener("click", function () {{ activate(tab, false); }});
    tab.addEventListener("keydown", function (event) {{
      var next = index;
      if (event.key === "ArrowRight") {{ next = (index + 1) % tabs.length; }}
      else if (event.key === "ArrowLeft") {{ next = (index - 1 + tabs.length) % tabs.length; }}
      else if (event.key === "Home") {{ next = 0; }}
      else if (event.key === "End") {{ next = tabs.length - 1; }}
      else {{ return; }}
      event.preventDefault();
      activate(tabs[next], true);
    }});
  }});
  var tourKey = {key_literal};
  var checks = Array.prototype.slice.call(document.querySelectorAll(".vc-tour-check"));
  var progress = document.getElementById("vc-tour-progress");
  var count = document.getElementById("vc-tour-count");
  var reset = document.getElementById("vc-tour-reset");
  var status = document.getElementById("vc-brief-status");
  function storageWorks() {{
    try {{
      var probe = "__vc_probe__";
      window.localStorage.setItem(probe, "1");
      window.localStorage.removeItem(probe);
      return true;
    }} catch (error) {{ return false; }}
  }}
  var canStore = storageWorks();
  if (!canStore && status) {{ status.textContent = "Progress is not saved in this browser."; }}
  function selectedEntries() {{
    return checks.filter(function (input) {{ return input.checked; }}).map(function (input) {{
      return input.getAttribute("data-step") + ":" + input.getAttribute("data-file");
    }});
  }}
  function updateProgress() {{
    var done = selectedEntries().length;
    if (progress) {{ progress.setAttribute("aria-valuenow", String(done)); }}
    if (count) {{ count.textContent = done + " / " + checks.length + " complete"; }}
    var fill = progress ? progress.querySelector(".vc-progress-fill") : null;
    if (fill) {{ fill.style.width = (checks.length ? Math.round(100 * done / checks.length) : 0) + "%"; }}
  }}
  function saveProgress() {{
    if (!canStore) {{ return; }}
    try {{
      window.localStorage.setItem(tourKey, JSON.stringify({{ version: 1, checked: selectedEntries() }}));
    }} catch (error) {{
      canStore = false;
      if (status) {{ status.textContent = "Progress is not saved in this browser."; }}
    }}
  }}
  function restoreProgress() {{
    if (!canStore) {{ return; }}
    try {{
      var raw = window.localStorage.getItem(tourKey);
      if (!raw || raw.length > 200000) {{ return; }}
      var saved = JSON.parse(raw);
      if (!saved || saved.version !== 1 || !Array.isArray(saved.checked)) {{ return; }}
      var known = {{}};
      checks.forEach(function (input) {{
        known[input.getAttribute("data-step") + ":" + input.getAttribute("data-file")] = true;
      }});
      saved.checked.forEach(function (entry) {{
        if (typeof entry === "string" && known[entry]) {{
          checks.forEach(function (input) {{
            if (input.getAttribute("data-step") + ":" + input.getAttribute("data-file") === entry) {{
              input.checked = true;
            }}
          }});
        }}
      }});
    }} catch (error) {{}}
  }}
  checks.forEach(function (input) {{
    input.addEventListener("change", function () {{ updateProgress(); saveProgress(); }});
  }});
  if (reset) {{
    reset.addEventListener("click", function () {{
      checks.forEach(function (input) {{ input.checked = false; }});
      updateProgress();
      if (canStore) {{ try {{ window.localStorage.removeItem(tourKey); }} catch (error) {{}} }}
    }});
  }}
  restoreProgress();
  updateProgress();
  var cards = Array.prototype.slice.call(document.querySelectorAll(".vc-flashcard"));
  var topic = document.getElementById("vc-filter-topic");
  var difficulty = document.getElementById("vc-filter-difficulty");
  var source = document.getElementById("vc-filter-source");
  var deckStatus = document.getElementById("vc-deck-status");
  function applyFilters() {{
    var shown = 0;
    cards.forEach(function (card) {{
      var ok = (!topic || topic.value === "all" || card.getAttribute("data-topic") === topic.value)
        && (!difficulty || difficulty.value === "all" || card.getAttribute("data-difficulty") === difficulty.value)
        && (!source || source.value === "all" || card.getAttribute("data-source") === source.value);
      card.hidden = !ok;
      if (ok) {{ shown += 1; }}
    }});
    if (deckStatus) {{ deckStatus.textContent = "Showing " + shown + " of " + cards.length + " cards."; }}
  }}
  [topic, difficulty, source].forEach(function (control) {{
    if (control) {{ control.addEventListener("change", applyFilters); }}
  }});
  applyFilters();
  cards.forEach(function (card) {{
    var reveal = card.querySelector("[data-role=reveal]");
    var answer = card.querySelector("[data-role=answer]");
    if (reveal && answer) {{
      reveal.addEventListener("click", function () {{
        var expanded = reveal.getAttribute("aria-expanded") === "true";
        reveal.setAttribute("aria-expanded", expanded ? "false" : "true");
        reveal.textContent = expanded ? "Reveal answer" : "Hide answer";
        answer.hidden = expanded;
      }});
    }}
    var ratingStatus = card.querySelector("[data-role=rating-status]");
    var ratingButtons = Array.prototype.slice.call(card.querySelectorAll("[data-rating]"));
    if (ratingStatus) {{ ratingStatus.textContent = "Not rated"; }}
    ratingButtons.forEach(function (button) {{
      button.addEventListener("click", function () {{
        ratingButtons.forEach(function (other) {{ other.setAttribute("aria-pressed", "false"); }});
        button.setAttribute("aria-pressed", "true");
        card.setAttribute("data-self-rating", button.getAttribute("data-rating"));
        var labels = {{ got_it: "Got it", review: "Review again", skip: "Skipped" }};
        if (ratingStatus) {{
          ratingStatus.textContent = "Rated: " + (labels[button.getAttribute("data-rating")] || "done");
        }}
      }});
    }});
  }});
  document.addEventListener("keydown", function (event) {{
    if (event.key !== "Escape") {{ return; }}
    cards.forEach(function (card) {{
      var reveal = card.querySelector("[data-role=reveal]");
      var answer = card.querySelector("[data-role=answer]");
      if (reveal && answer && !answer.hidden) {{
        reveal.setAttribute("aria-expanded", "false");
        reveal.textContent = "Reveal answer";
        answer.hidden = true;
      }}
    }});
  }});
}})();
"""


__all__ = ["BRIEF_EXTRA_CSS", "brief_deck_script"]
