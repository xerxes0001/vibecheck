"""v2.1 live Chromium audit of the demo and large generated maps."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from vibecheck.report.map_html import render_map_html

REPO_ROOT = Path(__file__).resolve().parents[2]
DEMO_MAP = REPO_ROOT / "docs" / "demo" / "messy-app-map.html"
_JSON_SCRIPT = re.compile(
    r'<script type="application/json" id="vc-map-data">(.*?)</script>',
    flags=re.DOTALL,
)
_JS_SCRIPT = re.compile(r"<script>(.*?)</script>", flags=re.DOTALL)


def _contrast(foreground: str, background: str) -> float:
    def _parse(value: str) -> tuple[float, float, float]:
        match = re.search(r"rgba?\(([^)]+)\)", value)
        assert match is not None, value
        parts = [float(part.strip()) for part in match.group(1).split(",")[:3]]
        return parts[0] / 255.0, parts[1] / 255.0, parts[2] / 255.0

    def _channel(value: float) -> float:
        return value / 12.92 if value <= 0.04045 else ((value + 0.055) / 1.055) ** 2.4

    def _luminance(color: tuple[float, float, float]) -> float:
        red, green, blue = (_channel(item) for item in color)
        return 0.2126 * red + 0.7152 * green + 0.0722 * blue

    first = _luminance(_parse(foreground))
    second = _luminance(_parse(background))
    lighter, darker = max(first, second), min(first, second)
    return (lighter + 0.05) / (darker + 0.05)


def _assert_contrast(page) -> None:
    samples = page.evaluate(
        """() => {
          function parseAlpha(color) {
            const match = color && color.match(/rgba?\\(([^)]+)\\)/);
            if (!match) return 0;
            const parts = match[1].split(",").map((item) => parseFloat(item));
            return parts.length > 3 ? parts[3] : 1;
          }
          function effectiveBackground(element) {
            let node = element;
            while (node && node.nodeType === 1) {
              const background = getComputedStyle(node).backgroundColor;
              if (parseAlpha(background) > 0.99) return background;
              node = node.parentElement;
            }
            return getComputedStyle(document.body).backgroundColor;
          }
          const selectors = [
            "h1",
            ".vc-subtitle",
            "#vc-status",
            ".vc-pill",
            ".vc-scorecard p",
            ".vc-flow-meta",
            "button",
            "#vc-truncation",
            ".vc-risk-fix_now",
            ".vc-risk-fix_soon"
          ];
          const results = [];
          for (const selector of selectors) {
            const element = document.querySelector(selector);
            if (!element) continue;
            const style = getComputedStyle(element);
            results.push({
              selector: selector,
              fg: style.color,
              bg: effectiveBackground(element)
            });
          }
          for (const selector of [".vc-node-label", ".vc-node-file"]) {
            const element = document.querySelector(selector);
            if (!element) continue;
            const card = element.closest(".vc-node").querySelector("rect.vc-card");
            results.push({
              selector: selector,
              fg: getComputedStyle(element).fill,
              bg: getComputedStyle(card).fill
            });
          }
          return results;
        }"""
    )
    assert len(samples) >= 6
    for sample in samples:
        ratio = _contrast(sample["fg"], sample["bg"])
        assert ratio >= 4.5, (sample, ratio)


def _assert_no_machine_paths(html: str) -> None:
    for forbidden in ("/root/", "/home/", "/tmp/", "C:\\Users\\", "C:\\Program"):
        assert forbidden not in html
    match = _JSON_SCRIPT.search(html)
    assert match is not None
    payload = json.loads(match.group(1))
    target = payload["graph"]["target"]
    assert not target.startswith(("/", "~"))
    assert not re.match(r"^[A-Za-z]:[\\/]", target)


def _assert_script_checks(html: str, tmp_path: Path) -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    match = _JS_SCRIPT.search(html)
    assert match is not None
    script_path = tmp_path / "map-script.js"
    script_path.write_text(match.group(1), encoding="utf-8")
    result = subprocess.run(
        [node, "--check", str(script_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def _assert_overflow(page) -> None:
    for width in (1440, 390):
        page.set_viewport_size({"width": width, "height": 900})
        page.wait_for_timeout(80)
        metrics = page.evaluate(
            "({scroll: document.documentElement.scrollWidth, "
            "inner: window.innerWidth, body: document.body.scrollWidth})"
        )
        assert metrics["scroll"] == metrics["inner"], (width, metrics)
        assert metrics["body"] <= metrics["inner"], (width, metrics)
    page.set_viewport_size({"width": 1440, "height": 900})
    page.wait_for_timeout(50)


def _exercise_interactions(page, *, clustered: bool) -> None:
    page.wait_for_selector("#vc-status:has-text('Map ready')")
    assert page.locator(".vc-node").count() > 0

    if clustered:
        assert page.locator(".vc-cluster").count() > 0
        page.locator(".vc-cluster").first.click()
        page.wait_for_selector("#vc-map-root[data-detail-effective='full']")
        assert page.locator("#vc-inspector").is_visible()
        assert page.locator("[data-inspector-file]").text_content()
        page.locator("#vc-inspector-close").click()
        page.locator("#vc-btn-detail-toggle").click()
        page.wait_for_selector("#vc-map-root[data-detail-effective='clustered']")
    else:
        page.locator(".vc-node").first.click()
        page.wait_for_selector("#vc-inspector", state="visible")
        assert page.locator("[data-inspector-role]").text_content()
        assert page.locator("[data-inspector-file]").text_content()
        page.locator("#vc-inspector-close").click()

    search = page.locator("#vc-search")
    search.fill("no-such-node-xyz")
    page.wait_for_timeout(50)
    assert page.locator(".vc-node:not(.is-hidden)").count() == 0
    search.fill("")
    page.wait_for_timeout(50)

    layer_pill = page.locator("[data-filter-layer]").first
    before = layer_pill.get_attribute("aria-pressed")
    layer_pill.click()
    assert layer_pill.get_attribute("aria-pressed") != before
    layer_pill.click()
    assert layer_pill.get_attribute("aria-pressed") == before

    risk_pill = page.locator("[data-filter-risk]").first
    before_risk = risk_pill.get_attribute("aria-pressed")
    risk_pill.click()
    assert risk_pill.get_attribute("aria-pressed") != before_risk
    risk_pill.click()
    assert risk_pill.get_attribute("aria-pressed") == before_risk

    if page.locator(".vc-flow").count():
        page.locator(".vc-flow").first.click()
        assert page.locator(".vc-node.is-trace").count() >= 1

    transform_before = page.locator("#vc-canvas").get_attribute("transform")
    page.locator("#vc-btn-zoom-in").click()
    assert page.locator("#vc-canvas").get_attribute("transform") != transform_before
    page.locator("#vc-btn-reset").click()
    assert page.locator("#vc-canvas").get_attribute("transform") in {
        None,
        "translate(0 0) scale(1)",
    }

    theme_before = page.locator("html").get_attribute("data-theme")
    page.locator("#vc-btn-theme").click()
    theme_after = page.locator("html").get_attribute("data-theme")
    assert theme_after in {"dark", "light"}
    assert theme_after != theme_before


def _open_page(page, path: Path) -> tuple[list[str], list[str]]:
    page_errors: list[str] = []
    console_errors: list[str] = []
    page.on("pageerror", lambda error: page_errors.append(str(error)))
    page.on(
        "console",
        lambda message: console_errors.append(message.text)
        if message.type == "error"
        else None,
    )
    page.goto(path.resolve().as_uri(), wait_until="load")
    return page_errors, console_errors


@pytest.fixture(scope="module")
def browser():
    sync_api = pytest.importorskip("playwright.sync_api")
    with sync_api.sync_playwright() as playwright:
        instance = playwright.chromium.launch(headless=True)
        try:
            yield instance
        finally:
            instance.close()


def test_demo_map_live_chromium_audit(browser, tmp_path: Path) -> None:
    html = DEMO_MAP.read_text(encoding="utf-8")
    _assert_no_machine_paths(html)
    _assert_script_checks(html, tmp_path)

    page = browser.new_page(viewport={"width": 1440, "height": 900})
    page_errors, console_errors = _open_page(page, DEMO_MAP)
    _exercise_interactions(page, clustered=False)
    _assert_contrast(page)
    page.locator("#vc-btn-theme").click()
    _assert_contrast(page)
    _assert_overflow(page)
    page.close()

    assert page_errors == []
    assert console_errors == []


def test_large_map_live_chromium_audit(
    browser, scale_bundle_v21, tmp_path: Path
) -> None:
    html = render_map_html(
        scale_bundle_v21.graph,
        findings=scale_bundle_v21.findings,
        detail="auto",
    )
    html_path = tmp_path / "large-map.html"
    html_path.write_text(html, encoding="utf-8")
    _assert_no_machine_paths(html)
    _assert_script_checks(html, tmp_path)

    page = browser.new_page(viewport={"width": 1440, "height": 900})
    page_errors, console_errors = _open_page(page, html_path)
    _exercise_interactions(page, clustered=True)
    _assert_contrast(page)
    page.locator("#vc-btn-theme").click()
    _assert_contrast(page)
    _assert_overflow(page)
    page.close()

    assert page_errors == []
    assert console_errors == []
