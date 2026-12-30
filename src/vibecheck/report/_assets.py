"""Shared self-contained HTML assets and escaping helpers."""

from __future__ import annotations

import html
import json
import unicodedata
from typing import Final

from vibecheck.redaction import redact_text

CSP_CONTENT: Final[str] = (
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
    "img-src data:; base-uri 'none'; form-action 'none'; connect-src 'none'"
)

BASE_THEME_CSS: Final[str] = """
:root {
  color-scheme: light;
  --bg: #f2f4f8;
  --panel: #ffffff;
  --panel-alt: #f8fafc;
  --text: #111827;
  --muted: #556170;
  --border: #d9e0e8;
  --accent: #2154d6;
  --accent-soft: #e8efff;
  --code-bg: #eef1f6;
  --danger: #b42318;
  --danger-bg: #fdecea;
  --danger-border: #f3c0ba;
  --caution: #9a5b06;
  --caution-bg: #fff5e0;
  --caution-border: #efd096;
  --ok: #067647;
  --ok-bg: #ecfdf3;
  --ok-border: #a9edc4;
  --info-bg: #eef4ff;
  --info-border: #c6d8ff;
  --vc-bg: var(--bg);
  --vc-panel: var(--panel);
  --vc-panel-alt: var(--panel-alt);
  --vc-text: var(--text);
  --vc-muted: var(--muted);
  --vc-border: var(--border);
  --vc-accent: var(--accent);
  --vc-accent-soft: var(--accent-soft);
  --vc-ok: var(--ok);
  --vc-ok-bg: var(--ok-bg);
}
html[data-theme="dark"] {
  color-scheme: dark;
  --bg: #0b1015;
  --panel: #151c25;
  --panel-alt: #1a232e;
  --text: #e8eef6;
  --muted: #9aa8b9;
  --border: #2a3644;
  --accent: #7fa6ff;
  --accent-soft: #1b2a44;
  --code-bg: #0f161e;
  --danger: #ff9188;
  --danger-bg: #3b1d1a;
  --danger-border: #6d2e28;
  --caution: #ffc46b;
  --caution-bg: #382b15;
  --caution-border: #6d5226;
  --ok: #6ee7a8;
  --ok-bg: #11271c;
  --ok-border: #245c3d;
  --info-bg: #16233a;
  --info-border: #2f4a78;
}
@media (prefers-color-scheme: dark) {
  html:not([data-theme="light"]) {
    color-scheme: dark;
    --bg: #0b1015;
    --panel: #151c25;
    --panel-alt: #1a232e;
    --text: #e8eef6;
    --muted: #9aa8b9;
    --border: #2a3644;
    --accent: #7fa6ff;
    --accent-soft: #1b2a44;
    --code-bg: #0f161e;
    --danger: #ff9188;
    --danger-bg: #3b1d1a;
    --danger-border: #6d2e28;
    --caution: #ffc46b;
    --caution-bg: #382b15;
    --caution-border: #6d5226;
    --ok: #6ee7a8;
    --ok-bg: #11271c;
    --ok-border: #245c3d;
    --info-bg: #16233a;
    --info-border: #2f4a78;
  }
}
* { box-sizing: border-box; }
html { scroll-behavior: smooth; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font: 16px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto,
        "Helvetica Neue", Arial, sans-serif;
}
button, input { font: inherit; color: inherit; }
button:focus-visible, input:focus-visible, [tabindex="0"]:focus-visible {
  outline: 3px solid var(--accent);
  outline-offset: 2px;
}
.skip-link {
  position: absolute;
  left: -9999px;
  top: 0;
  background: var(--panel);
  color: var(--text);
  padding: 10px 14px;
  border-radius: 8px;
  z-index: 10;
}
.skip-link:focus { left: 12px; top: 12px; }
.table-wrap { max-width: 100%; overflow-x: auto; }
[hidden] { display: none !important; }
@media (prefers-reduced-motion: reduce) {
  html { scroll-behavior: auto; }
  *, *::before, *::after {
    animation-duration: .01ms !important;
    animation-iteration-count: 1 !important;
    transition-duration: .01ms !important;
  }
}
@media print {
  body { background: #fff; color: #000; }
  .skip-link, .copy-btn, [data-theme-toggle] { display: none !important; }
}
"""


def csp_meta() -> str:
    return (
        '<meta http-equiv="Content-Security-Policy" '
        f'content="{CSP_CONTENT}">'
    )


def escape_text(value: object, *, redact: bool = False) -> str:
    text = "" if value is None else str(value)
    if redact:
        text = redact_text(text)
    cleaned = "".join(
        character
        if character in "\n\t\u2028\u2029"
        else (
            " "
            if unicodedata.category(character) in {"Cc", "Cf"}
            else character
        )
        for character in text
    )
    escaped = html.escape(cleaned, quote=True)
    return escaped.replace("\u2028", "&#8232;").replace("\u2029", "&#8233;")


def escape_attr(value: object, *, redact: bool = False) -> str:
    text = "" if value is None else str(value)
    text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    return escape_text(text, redact=redact)


def safe_json_for_script(payload: object) -> str:
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return (
        raw.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def json_script_element(element_id: str, payload: object) -> str:
    escaped_id = escape_attr(element_id)
    return (
        f'<script type="application/json" id="{escaped_id}">'
        f"{safe_json_for_script(payload)}</script>"
    )


def table_wrap(inner_html: str, *, label: str | None = None) -> str:
    aria = (
        f' aria-label="{escape_attr(label)}"'
        if label is not None
        else ""
    )
    return (
        f'<div class="table-wrap" tabindex="0"{aria}>'
        f"{inner_html}</div>"
    )


def theme_script(
    *,
    storage_key: str = "vibecheck-theme",
    toggle_selector: str = "[data-theme-toggle]",
) -> str:
    key_literal = json.dumps(storage_key)
    selector_literal = json.dumps(toggle_selector)
    return f"""
(function () {{
  "use strict";
  var key = {key_literal};
  var root = document.documentElement;
  var toggle = document.querySelector({selector_literal});
  function stored() {{ try {{ return window.localStorage.getItem(key); }} catch (error) {{ return null; }} }}
  function prefersDark() {{ return Boolean(window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches); }}
  function apply(theme) {{
    var dark = theme === "dark";
    root.setAttribute("data-theme", dark ? "dark" : "light");
    if (toggle) {{
      toggle.setAttribute("aria-pressed", dark ? "true" : "false");
      toggle.textContent = dark ? "Light mode" : "Dark mode";
    }}
  }}
  apply(stored() || (prefersDark() ? "dark" : "light"));
  if (toggle) {{
    toggle.addEventListener("click", function () {{
      var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
      apply(next);
      try {{ window.localStorage.setItem(key, next); }} catch (error) {{}}
    }});
  }}
}})();
"""


def clipboard_script(*, status_element_id: str | None = None) -> str:
    status_literal = json.dumps(status_element_id or "")
    return f"""
(function () {{
  "use strict";
  var statusId = {status_literal};
  function announce(message) {{
    var status = statusId ? document.getElementById(statusId) : null;
    if (status) {{ status.textContent = message; }}
  }}
  function fallback(text) {{
    var area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "readonly");
    area.style.position = "fixed";
    area.style.left = "-9999px";
    document.body.appendChild(area);
    area.select();
    try {{ document.execCommand("copy"); }} catch (error) {{}}
    document.body.removeChild(area);
  }}
  document.addEventListener("click", function (event) {{
    var button = event.target && event.target.closest
      ? event.target.closest("[data-copy-target]") : null;
    if (!button) {{ return; }}
    var target = document.getElementById(button.getAttribute("data-copy-target") || "");
    if (!target || !target.textContent) {{ return; }}
    var text = target.textContent;
    var label = button.getAttribute("data-label") || button.textContent;
    button.setAttribute("data-label", label);
    function done() {{
      button.textContent = "Copied";
      window.setTimeout(function () {{ button.textContent = label; }}, 1400);
      announce("Copied to clipboard");
    }}
    try {{
      if (navigator.clipboard && navigator.clipboard.writeText) {{
        navigator.clipboard.writeText(text).then(done, function () {{
          fallback(text); done();
        }});
      }} else {{
        fallback(text); done();
      }}
    }} catch (error) {{ fallback(text); done(); }}
  }});
}})();
"""


def copy_button(*, target_id: str, label: str = "Copy fix prompt") -> str:
    target = escape_attr(target_id)
    text = escape_attr(label)
    return (
        f'<button type="button" class="copy-btn" data-copy-target="{target}" '
        f'data-label="{text}">{escape_text(label)}</button>'
    )


def base_document(
    *,
    title: str,
    body: str,
    extra_css: str = "",
    scripts: tuple[str, ...] = (),
    body_class: str = "",
    skip_href: str | None = None,
    skip_label: str = "Skip to content",
) -> str:
    skip = (
        f'<a class="skip-link" href="{escape_attr(skip_href)}">'
        f"{escape_text(skip_label)}</a>"
        if skip_href is not None
        else ""
    )
    class_attr = (
        f' class="{escape_attr(body_class)}"'
        if body_class
        else ""
    )
    script_html = "".join(
        f"<script>{script}</script>" for script in scripts
    )
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"{csp_meta()}\n"
        f"<title>{escape_text(title, redact=True)}</title>\n"
        f"<style>{BASE_THEME_CSS}{extra_css}</style>\n"
        "</head>\n"
        f"<body{class_attr}>\n"
        f"{skip}{body}\n"
        f"{script_html}\n"
        "</body>\n"
        "</html>\n"
    )


__all__ = [
    "BASE_THEME_CSS",
    "CSP_CONTENT",
    "base_document",
    "clipboard_script",
    "copy_button",
    "csp_meta",
    "escape_attr",
    "escape_text",
    "json_script_element",
    "safe_json_for_script",
    "table_wrap",
    "theme_script",
]
