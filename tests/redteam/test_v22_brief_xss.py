"""Adversarial XSS and self-contained HTML/Markdown coverage for v2.2 briefs."""

from __future__ import annotations

import json
import re
import sys
from dataclasses import replace
from pathlib import Path

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "fixtures" / "redteam" / "v22"),
)

from builders import hostile_brief

from vibecheck.export.brief_markdown import render_brief_markdown
from vibecheck.report._assets import CSP_CONTENT
from vibecheck.report.brief_html import render_brief_html

_JSON_SCRIPT = re.compile(
    r'<script type="application/json" id="vc-brief-data">(.*?)</script>',
    flags=re.DOTALL,
)
_ALL_SCRIPTS = re.compile(r"<script([^>]*)>(.*?)</script>", flags=re.DOTALL)
_RAW_HTML_TAG = re.compile(r"<[^>]+>")


def test_brief_html_blocks_script_breakout_and_encodes_hostile_fields() -> None:
    report, payloads = hostile_brief()
    page = render_brief_html(report)

    assert page.count(CSP_CONTENT) == 1
    assert page.count('http-equiv="Content-Security-Policy"') == 1
    assert page.count("<script") == 4
    assert page.count("</script>") == 4

    scripts = _ALL_SCRIPTS.findall(page)
    assert sum("application/json" in attrs for attrs, _ in scripts) == 1
    assert all("src=" not in attrs for attrs, _ in scripts)
    assert "<link" not in page
    assert "<iframe" not in page
    assert "<object" not in page
    assert "http://" not in page
    assert "https://" not in page
    assert "<img src=x" not in page
    assert "<svg onload=" not in page
    assert 'onclick="alert(1)"' not in page
    assert "innerHTML" not in page
    assert "new Function" not in page
    assert "document.write" not in page
    assert "eval(" not in page

    match = _JSON_SCRIPT.search(page)
    assert match is not None
    encoded = match.group(1)
    assert "<" not in encoded and ">" not in encoded
    assert "\\u2028" in encoded and "\\u2029" in encoded
    embedded = json.loads(encoded)
    assert embedded["target"] == payloads["script"] + payloads["paragraph_separator"]
    assert payloads["secret_aws"] not in page
    assert payloads["secret_openai"] not in page
    assert payloads["credential_url"] not in page
    assert "&#8232;" in page and "&#8233;" in page
    assert page.count("vibecheck-brief-tour:") >= 1


def test_brief_markdown_only_emits_fixed_details_tags() -> None:
    report, payloads = hostile_brief()
    markdown = render_brief_markdown(report)

    raw_tags = set(_RAW_HTML_TAG.findall(markdown))
    assert raw_tags == {
        "<details>",
        "</details>",
        "<summary>",
        "</summary>",
    }
    assert markdown.count("<details>") == 1
    assert markdown.count("</details>") == 1
    assert "<script" not in markdown
    assert "<img" not in markdown
    assert "](javascript:" not in markdown
    assert payloads["secret_aws"] not in markdown
    assert payloads["secret_openai"] not in markdown
    assert payloads["credential_url"] not in markdown
    assert "&lt;script&gt;" in markdown
    assert "&lt;/details&gt;" in markdown


def test_brief_title_schema_and_mode_never_echo_secrets() -> None:
    report, payloads = hostile_brief()
    secret = payloads["secret_aws"]
    poisoned = replace(
        report,
        schema_version=f"2.2-{secret}",
        mode=f"interview-{secret}",
    )

    page = render_brief_html(poisoned, title=f"Study {secret}")
    markdown = render_brief_markdown(poisoned)

    assert secret not in page
    assert secret not in markdown
    assert "********" in page


def test_brief_html_has_no_network_or_dynamic_execution_surface() -> None:
    report, _ = hostile_brief()
    page = render_brief_html(report)

    assert "@import" not in page
    assert "<base " not in page
    assert "fetch(" not in page
    assert "XMLHttpRequest" not in page
    assert "WebSocket" not in page
    assert "navigator.sendBeacon" not in page
