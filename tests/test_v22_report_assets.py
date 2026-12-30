"""Wave 1 tests for the shared report HTML asset contract."""

from __future__ import annotations

import json
from pathlib import Path

from vibecheck.graph.models import GraphNode, Layer, NodeKind, RepoGraph
from vibecheck.models import (
    DeployReadiness,
    DeployState,
    ProjectProfile,
    ScanReport,
    ScanSummary,
)
from vibecheck.report._assets import (
    BASE_THEME_CSS,
    CSP_CONTENT,
    base_document,
    clipboard_script,
    copy_button,
    csp_meta,
    escape_attr,
    escape_text,
    json_script_element,
    safe_json_for_script,
    table_wrap,
    theme_script,
)


def test_csp_and_safe_json_contract() -> None:
    assert CSP_CONTENT == (
        "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
        "img-src data:; base-uri 'none'; form-action 'none'; connect-src 'none'"
    )
    assert csp_meta() == (
        '<meta http-equiv="Content-Security-Policy" '
        f'content="{CSP_CONTENT}">'
    )
    payload = {"text": "</script><script>alert(1)</script>\u2028\u2029&<>"}
    encoded = safe_json_for_script(payload)
    assert "</script" not in encoded
    assert "\\u003c/script" in encoded
    assert "\\u2028" in encoded and "\\u2029" in encoded
    assert json.loads(encoded) == payload


def test_text_attr_theme_and_clipboard_helpers() -> None:
    assert escape_text("a\u2028b\x1b") == "a&#8232;b "
    assert escape_attr("a\nb\tc") == "a b c"
    assert escape_text("<script>&</script>") == "&lt;script&gt;&amp;&lt;/script&gt;"
    assert "1234567890" not in escape_text("AKIA1234567890B3VC", redact=True)
    page = base_document(
        title="T",
        body='<main id="x">ok</main>',
        scripts=("1;",),
        skip_href="#x",
    )
    assert "Content-Security-Policy" in page and CSP_CONTENT in page
    assert 'id="x"' in page
    assert "vibecheck-theme" in theme_script(toggle_selector="#t")
    assert "data-copy-target" in clipboard_script(status_element_id="s")
    assert 'data-copy-target="target"' in copy_button(target_id="target")


def test_theme_css_table_and_json_script_contracts() -> None:
    css = BASE_THEME_CSS
    assert "--bg:" in css and "--vc-bg: var(--bg)" in css
    assert '.table-wrap {' in css and ".skip-link" in css
    wrapped = table_wrap("<table><tr><td>x</td></tr></table>", label='A "label"')
    assert '<div class="table-wrap" tabindex="0"' in wrapped
    assert 'aria-label="A &quot;label&quot;"' in wrapped
    assert wrapped.endswith("</div>")
    script = json_script_element("data", {"x": "</script>"})
    assert script.startswith('<script type="application/json" id="data">')
    payload = script.removeprefix('<script type="application/json" id="data">')
    assert "</script" not in payload.removesuffix("</script>")
    assert script.endswith("</script>")


def test_scan_html_uses_shared_assets() -> None:
    from vibecheck.report.html import render_html

    report = ScanReport(
        profile=ProjectProfile(root="."),
        readiness=DeployReadiness(
            state=DeployState.READY_TO_SHIP,
            label="Ready",
        ),
        summary=ScanSummary(),
    )

    page = render_html(report)

    assert CSP_CONTENT in page
    assert "data-theme-toggle" in page
    assert 'id="theme-toggle"' in page
    assert page.count("<script") == 1
    assert "--bg:" in page and "--text:" in page
    assert (
        len(Path("src/vibecheck/report/html.py").read_text(encoding="utf-8").splitlines())
        < 400
    )
    assert (
        len(
            Path("src/vibecheck/report/_html_script.py")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        < 400
    )


def test_map_html_uses_shared_theme_and_clipboard() -> None:
    from vibecheck.report.map_html import render_map_html

    graph = RepoGraph(
        nodes=(
            GraphNode(
                id="file:app.py",
                kind=NodeKind.SERVICE_MODULE,
                layer=Layer.LOGIC,
                label="app.py",
                file="app.py",
            ),
        )
    )

    page = render_map_html(graph, detail="auto")

    assert CSP_CONTENT in page
    assert "vibecheck-theme" in page
    assert "vibecheck-map-theme" not in page
    assert 'data-copy-target="vc-fix-prompt"' in page
    assert (
        len(
            Path("src/vibecheck/report/map_html.py")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        < 400
    )
    for path in (
        "src/vibecheck/report/_map_assets.py",
        "src/vibecheck/report/_map_view.py",
        "src/vibecheck/report/_map_svg.py",
        "src/vibecheck/report/_map_sections.py",
    ):
        assert len(Path(path).read_text(encoding="utf-8").splitlines()) <= 350
