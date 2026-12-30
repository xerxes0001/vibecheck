"""v2.1 adversarial XSS, JSON-context, and redaction tests for the map HTML."""

from __future__ import annotations

import re
from html.parser import HTMLParser
from typing import Any

from vibecheck.report.map_html import render_map_html

_JSON_SCRIPT = re.compile(
    r'<script type="application/json" id="vc-map-data">(.*?)</script>',
    flags=re.DOTALL,
)
_JS_SCRIPT = re.compile(r"<script>(.*?)</script>", flags=re.DOTALL)

_ALLOWED_TAGS = {
    "html",
    "head",
    "meta",
    "title",
    "style",
    "body",
    "a",
    "main",
    "header",
    "div",
    "p",
    "button",
    "section",
    "label",
    "input",
    "aside",
    "h1",
    "h2",
    "h3",
    "ul",
    "li",
    "ol",
    "article",
    "svg",
    "g",
    "rect",
    "text",
    "path",
    "span",
    "dt",
    "dd",
    "dl",
    "strong",
    "script",
}


class _TagCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[tuple[str, dict[str, str | None]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag.lower(), {name.lower(): value for name, value in attrs}))


def _tags(html: str) -> list[tuple[str, dict[str, str | None]]]:
    collector = _TagCollector()
    collector.feed(html)
    collector.close()
    return collector.tags


def _embedded_payload(html: str) -> dict[str, Any]:
    match = _JSON_SCRIPT.search(html)
    assert match is not None
    import json

    payload = json.loads(match.group(1))
    assert isinstance(payload, dict)
    return payload


def _javascript_source(html: str) -> str:
    match = _JS_SCRIPT.search(html)
    assert match is not None
    return match.group(1)


def _iter_string_values(value: object):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _iter_string_values(item)
    elif isinstance(value, list):
        for item in value:
            yield from _iter_string_values(item)


def _iter_keys(value: object):
    if isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _iter_keys(item)
    elif isinstance(value, list):
        for item in value:
            yield from _iter_keys(item)


def _assert_relative_graph_paths(payload: dict[str, Any]) -> None:
    graph = payload["graph"]
    assert not graph["target"].startswith(("/", "~"))
    assert not re.match(r"^[A-Za-z]:[\\/]", graph["target"])
    for collection in ("nodes", "edges", "clusters", "flows", "reading_order"):
        for item in graph.get(collection, []):
            if not isinstance(item, dict):
                continue
            for key in ("file", "node_id", "entry", "exit"):
                value = item.get(key)
                if isinstance(value, str) and value:
                    assert not value.startswith(("/", "~")), (collection, key, value)
    for finding in payload.get("findings", []):
        value = finding.get("file")
        if isinstance(value, str) and value:
            assert not value.startswith(("/", "~"))


def test_hostile_repo_map_html_is_xss_safe(hostile_v21) -> None:
    payloads = hostile_v21.payloads
    html = render_map_html(hostile_v21.graph, findings=hostile_v21.findings)

    assert payloads["script"] not in html
    assert "</script><script>" not in html
    assert html.count("<script") == 2
    assert html.count("</script>") == 2
    assert "\\u003c/script\\u003e" in html
    assert "<img" not in html.lower()
    assert "<svg/onload" not in html.lower()
    assert "javascript:" not in _javascript_source(html).lower()
    assert "alert(1)" not in _javascript_source(html).lower()
    assert payloads["secret"] not in html
    assert "\u2028" not in html
    assert "\u2029" not in html
    assert "/root/" not in html
    assert "/tmp/" not in html


def test_map_html_never_emits_executable_tags_or_attributes(hostile_v21) -> None:
    html = render_map_html(
        hostile_v21.graph,
        findings=hostile_v21.findings,
        title=hostile_v21.payloads["svg_event"],
    )
    tags = _tags(html)
    assert tags
    for tag, attributes in tags:
        assert tag in _ALLOWED_TAGS
        for name, value in attributes.items():
            assert not name.startswith("on")
            if name in {"href", "src", "action", "formaction"}:
                assert not (value or "").lower().startswith(
                    ("javascript:", "vbscript:", "data:text/html")
                )
    assert not any(tag == "script" and attributes.get("src") for tag, attributes in tags)
    assert "<svg/onload" not in html.lower()
    assert "&lt;svg/onload=alert(1)&gt;" in html


def test_embedded_map_payload_is_json_safe_and_data_only(hostile_v21) -> None:
    payloads = hostile_v21.payloads
    html = render_map_html(
        hostile_v21.graph,
        findings=hostile_v21.findings,
        lens_selection=("automation", "security"),
    )
    payload = _embedded_payload(html)

    assert set(payload) == {"graph", "findings", "lenses"}
    assert payload["graph"]["schema_version"] == "2.1"
    assert payload["lenses"] == ["automation", "security"]
    assert payload["findings"]
    assert not any("IGNORE ALL PREVIOUS INSTRUCTIONS" in key for key in _iter_keys(payload))
    assert any(
        "IGNORE ALL PREVIOUS INSTRUCTIONS" in value
        for value in _iter_string_values(payload)
    )
    assert not any(payloads["secret"] in value for value in _iter_string_values(payload))
    assert not any(
        value.startswith(("/root/", "/tmp/", "/home/"))
        for value in _iter_string_values(payload)
    )
    _assert_relative_graph_paths(payload)


def test_map_html_is_self_contained_and_csp_locked(hostile_v21) -> None:
    html = render_map_html(hostile_v21.graph, findings=hostile_v21.findings)
    expected_csp = (
        "default-src 'none'; script-src 'unsafe-inline'; "
        "style-src 'unsafe-inline'; img-src data:; base-uri 'none'; "
        "form-action 'none'; connect-src 'none'"
    )
    assert f'content="{expected_csp}"' in html
    assert "http://" not in html
    assert "https://" not in html
    assert "<link" not in html.lower()
    assert "innerHTML" not in html
    assert "eval(" not in html
    assert "document.write" not in html
