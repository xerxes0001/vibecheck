"""Self-contained HTML report with one-click fix prompts.

The report is a single file with its styles and script inline, so it opens by
double-clicking and needs no network. Everything taken from the scanned
project is escaped before it reaches the page.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import datetime
from html import escape
from pathlib import Path

from vibecheck.models import Finding, Severity

# The guide's ranking, in the words a person who does not read code needs.
_FIX_NOW = "Fix now"
_FIX_SOON = "Fix soon"
_MINOR = "Minor"

_BUCKETS: dict[str, tuple[Severity, ...]] = {
    _FIX_NOW: (Severity.CRITICAL, Severity.HIGH),
    _FIX_SOON: (Severity.MEDIUM,),
    _MINOR: (Severity.LOW, Severity.INFO),
}

_BUCKET_BLURB: dict[str, str] = {
    _FIX_NOW: "Leaked keys, holes someone can break in through, or code that cannot run.",
    _FIX_SOON: "Likely crashes, missing pieces and packages with known problems.",
    _MINOR: "Leftovers and tidiness. Nothing here is dangerous on its own.",
}

_BUCKET_CLASS: dict[str, str] = {_FIX_NOW: "now", _FIX_SOON: "soon", _MINOR: "minor"}

# Technical words that appear in findings, explained the first time they show up.
_GLOSSARY: dict[str, str] = {
    "CORS": (
        "A browser rule about which websites may call your API. Open to every origin "
        "means any site can call it using the visitor's login."
    ),
    "SQL injection": (
        "Building a database query by gluing text together, so someone can type "
        "database commands into a form and have them run."
    ),
    "dependency": (
        "A package your project installs and relies on. Vulnerable ones are fixed by "
        "upgrading to a newer version."
    ),
    "shell command": (
        "A command handed to the operating system. If any part of it comes from a user, "
        "that user can run their own commands."
    ),
    "TLS": "The encryption behind https. Turning verification off means the connection can be read.",
    "hardcoded": "Typed directly into the code instead of being kept in a setting or a secret store.",
    "debug mode": (
        "A development setting that shows internal detail and error pages. It should be "
        "off for anything real people use."
    ),
    "innerHTML": "The property that renders text as HTML, so anything a user typed becomes markup.",
    "eval": "A function that runs whatever text it is given as code.",
}

_STATUS_TEXT: dict[str, str] = {
    "ran": "ran",
    "missing": "not installed",
    "failed": "could not run",
    "skipped": "skipped",
}

_STYLE = """
:root { color-scheme: light dark; }
* { box-sizing: border-box; }
body { margin: 0; padding: 32px 20px 64px; font: 16px/1.55 -apple-system, "Segoe UI", Roboto, sans-serif;
       background: #f6f7f9; color: #14161a; }
.wrap { max-width: 860px; margin: 0 auto; }
h1 { font-size: 26px; margin: 0 0 4px; }
.sub { color: #5b6472; margin: 0 0 28px; font-size: 14px; }
.card { background: #fff; border: 1px solid #e3e6ea; border-radius: 12px; padding: 20px 22px; margin: 0 0 18px; }
.summary { display: flex; gap: 14px; flex-wrap: wrap; }
.tile { flex: 1 1 180px; border-radius: 10px; padding: 14px 16px; border: 1px solid #e3e6ea; }
.tile .n { font-size: 30px; font-weight: 700; line-height: 1; }
.tile .k { font-size: 14px; font-weight: 600; margin-top: 6px; }
.tile .d { font-size: 13px; color: #5b6472; margin-top: 4px; }
.tile.now { background: #fdeceb; border-color: #f6c9c5; }
.tile.soon { background: #fff6e5; border-color: #f5dfae; }
.tile.minor { background: #eef3fb; border-color: #cfdcf0; }
h2 { font-size: 18px; margin: 30px 0 12px; }
table { width: 100%; border-collapse: collapse; font-size: 14px; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #eceef1; }
th { color: #5b6472; font-weight: 600; }
.finding { border-left: 5px solid #cfd5dd; }
.finding.now { border-left-color: #d93025; }
.finding.soon { border-left-color: #e8a33d; }
.finding.minor { border-left-color: #7b93bb; }
.finding h3 { font-size: 17px; margin: 0 0 6px; }
.where { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; color: #5b6472; }
.label { font-size: 12px; text-transform: uppercase; letter-spacing: .04em; color: #5b6472;
         margin: 16px 0 4px; font-weight: 700; }
p { margin: 0 0 10px; }
.secret { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; background: #f2f4f7;
          padding: 2px 6px; border-radius: 5px; font-size: 13px; }
button { font: inherit; font-size: 14px; padding: 8px 14px; border-radius: 8px; cursor: pointer;
         border: 1px solid #c7cdd6; background: #fff; margin-top: 12px; }
button:hover { background: #f2f4f7; }
.hidden { display: none; }
ul { margin: 0; padding-left: 20px; }
li { margin-bottom: 6px; }
footer { color: #5b6472; font-size: 13px; margin-top: 34px; }
@media (prefers-color-scheme: dark) {
  body { background: #14161a; color: #e8eaed; }
  .card, button { background: #1c1f24; border-color: #2c313a; }
  .tile.now { background: #33201f; border-color: #5c2f2c; }
  .tile.soon { background: #332a1b; border-color: #5c4a2c; }
  .tile.minor { background: #1e2532; border-color: #2f3d54; }
  .secret { background: #24282f; }
  th, td { border-color: #2c313a; }
  .sub, .where, .label, th, footer, .tile .d { color: #9aa3b0; }
  button:hover { background: #24282f; }
}
"""

_SCRIPT = """
function copyFix(id, btn) {
  var el = document.getElementById(id);
  if (!el) { return; }
  var text = el.textContent;
  var done = function () {
    var old = btn.textContent;
    btn.textContent = "Copied";
    setTimeout(function () { btn.textContent = old; }, 1500);
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(done, function () { fallback(text, done); });
  } else {
    fallback(text, done);
  }
}
function fallback(text, done) {
  var area = document.createElement("textarea");
  area.value = text;
  area.style.position = "fixed";
  area.style.opacity = "0";
  document.body.appendChild(area);
  area.select();
  try { document.execCommand("copy"); done(); } catch (e) { /* nothing else to try */ }
  document.body.removeChild(area);
}
"""


def _bucket_for(severity: Severity) -> str:
    for bucket, severities in _BUCKETS.items():
        if severity in severities:
            return bucket
    return _MINOR


def _glossary_entries(findings: Sequence[Finding]) -> list[tuple[str, str]]:
    haystack = " ".join(
        f"{finding.title} {finding.plain_explanation} {finding.what_could_happen} {finding.rule}"
        for finding in findings
    ).lower()
    return [
        (term, text)
        for term, text in sorted(_GLOSSARY.items())
        if term.lower() in haystack
    ]


def _finding_html(finding: Finding, number: int) -> str:
    bucket = _bucket_for(finding.severity)
    location = finding.file or "unknown location"
    if finding.file and finding.line is not None:
        location = f"{finding.file}, line {finding.line}"

    parts = [
        f'<div class="card finding {_BUCKET_CLASS[bucket]}">',
        f"<h3>{number}. {escape(finding.title)}</h3>",
        f'<div class="where">{escape(location)}</div>',
    ]
    if finding.snippet:
        parts.append(
            '<div class="label">Found in the file</div>'
            f'<p><span class="secret">{escape(finding.snippet)}</span></p>'
        )
    if finding.plain_explanation and finding.plain_explanation != finding.title:
        parts.append('<div class="label">What is wrong</div>')
        parts.append(f"<p>{escape(finding.plain_explanation)}</p>")
    if finding.what_could_happen:
        parts.append('<div class="label">What could happen</div>')
        parts.append(f"<p>{escape(finding.what_could_happen)}</p>")
    if finding.explained_by:
        parts.append(
            '<p class="sub" style="margin:0 0 8px;font-size:13px">'
            f"Put in simpler words by {escape(finding.explained_by)} on this computer.</p>"
        )

    target = f"fix-{number}"
    parts.append(
        f'<button type="button" onclick="copyFix(\'{target}\', this)">Copy fix prompt</button>'
    )
    parts.append(f'<pre id="{target}" class="hidden">{escape(finding.fix_prompt)}</pre>')
    parts.append("</div>")
    return "\n".join(parts)


def render_html(
    findings: Sequence[Finding],
    *,
    root: str | Path | None = None,
    detected: dict[str, list[str]] | None = None,
    checks: Sequence[tuple[str, str, str]] | None = None,
) -> str:
    """Build the whole report as one HTML document."""
    findings = list(findings)
    checks = list(checks or [])

    counts = {bucket: 0 for bucket in _BUCKETS}
    for finding in findings:
        counts[_bucket_for(finding.severity)] += 1

    languages = ", ".join((detected or {}).get("languages") or []) or "none detected"
    when = datetime.now().strftime("%d %B %Y, %H:%M")

    out: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>VibeCheck report{'' if root is None else ' for ' + escape(str(root))}</title>",
        f"<style>{_STYLE}</style>",
        "</head>",
        "<body>",
        '<div class="wrap">',
        "<h1>VibeCheck report</h1>",
        (
            f'<p class="sub">Scanned {escape(str(root)) if root is not None else "a project"} '
            f"on {escape(when)}. Languages found: {escape(languages)}.</p>"
        ),
        '<div class="card"><div class="summary">',
    ]

    for bucket in (_FIX_NOW, _FIX_SOON, _MINOR):
        out.append(
            f'<div class="tile {_BUCKET_CLASS[bucket]}">'
            f'<div class="n">{counts[bucket]}</div>'
            f'<div class="k">{escape(bucket)}</div>'
            f'<div class="d">{escape(_BUCKET_BLURB[bucket])}</div>'
            "</div>"
        )
    out.append("</div></div>")

    if checks:
        out.append('<div class="card"><div class="label">Checks</div>')
        out.append("<table><tr><th>Check</th><th>Result</th><th>Note</th></tr>")
        for name, status, reason in checks:
            out.append(
                f"<tr><td>{escape(name)}</td>"
                f"<td>{escape(_STATUS_TEXT.get(status, status))}</td>"
                f"<td>{escape(reason)}</td></tr>"
            )
        out.append("</table>")
        incomplete = [name for name, status, _ in checks if status != "ran"]
        if incomplete:
            out.append(
                '<p class="sub" style="margin:12px 0 0">'
                f"{escape(', '.join(incomplete))} did not run, so this report cannot "
                "say anything about what they would have found.</p>"
            )
        out.append("</div>")

    if not findings:
        out.append('<div class="card"><h2 style="margin-top:0">Nothing to fix</h2>')
        out.append(
            "<p>The checks that ran found nothing to report. That is not proof the "
            "project is safe: it only means these checks did not catch anything.</p></div>"
        )
    else:
        number = 0
        for bucket in (_FIX_NOW, _FIX_SOON, _MINOR):
            group = [item for item in findings if _bucket_for(item.severity) == bucket]
            if not group:
                continue
            out.append(f"<h2>{escape(bucket)} ({len(group)})</h2>")
            for finding in group:
                number += 1
                out.append(_finding_html(finding, number))

    glossary = _glossary_entries(findings)
    if glossary:
        out.append('<div class="card"><h2 style="margin-top:0">Words in this report</h2><ul>')
        for term, text in glossary:
            out.append(f"<li><strong>{escape(term)}</strong>: {escape(text)}</li>")
        out.append("</ul></div>")

    explained = sorted({item.explained_by for item in findings if item.explained_by})
    if explained:
        privacy = (
            "Nothing in this report left this computer. A local model ("
            + escape(", ".join(explained))
            + ") rewrote some of the wording, and it runs on this machine."
        )
    else:
        privacy = (
            "Nothing in this report was sent anywhere. It was written on this computer."
        )

    out.append(
        '<footer><p>VibeCheck runs scanners that already exist and explains what they '
        "found. It cannot prove the project is free of problems, and it cannot tell you "
        "whether the project does what you wanted it to do.</p>"
        f"<p>{privacy}</p></footer>"
    )
    out.extend(["</div>", f"<script>{_SCRIPT}</script>", "</body>", "</html>", ""])
    return "\n".join(out)


def findings_as_json(findings: Sequence[Finding]) -> str:
    """Serialise findings for ``findings.json``."""
    return json.dumps(
        [
            {
                "id": finding.id,
                "tool": finding.tool,
                "rule": finding.rule,
                "title": finding.title,
                "severity": finding.severity.value,
                "confidence": finding.confidence.value,
                "file": finding.file,
                "line": finding.line,
                "snippet": finding.snippet,
                "plain_explanation": finding.plain_explanation,
                "what_could_happen": finding.what_could_happen,
                "fix_prompt": finding.fix_prompt,
                "explained_by": finding.explained_by,
            }
            for finding in findings
        ],
        indent=2,
    )
