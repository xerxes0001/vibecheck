"""Live Chromium audit of the v2.2 four-tab study brief demo."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from vibecheck.report._assets import CSP_CONTENT

REPO_ROOT = Path(__file__).resolve().parents[2]
DEMO_BRIEF = REPO_ROOT / "docs" / "demo" / "messy-app-brief.html"
TAB_KEYS = ("overview", "tour", "flashcards", "posture")
_JSON_SCRIPT = re.compile(
    r'<script type="application/json" id="vc-brief-data">(.*?)</script>',
    flags=re.DOTALL,
)
_JS_SCRIPTS = re.compile(r"<script>(.*?)</script>", flags=re.DOTALL)


def _contrast(foreground: str, background: str) -> float:
    def _parse(value: str) -> tuple[float, float, float]:
        match = re.search(r"rgba?\(([^)]+)\)", value)
        assert match is not None, value
        parts = [float(part.strip()) for part in match.group(1).split(",")[:3]]
        return parts[0] / 255.0, parts[1] / 255.0, parts[2] / 255.0

    def _channel(value: float) -> float:
        return (
            value / 12.92
            if value <= 0.04045
            else ((value + 0.055) / 1.055) ** 2.4
        )

    def _luminance(color: tuple[float, float, float]) -> float:
        red, green, blue = (_channel(item) for item in color)
        return 0.2126 * red + 0.7152 * green + 0.0722 * blue

    first = _luminance(_parse(foreground))
    second = _luminance(_parse(background))
    lighter, darker = max(first, second), min(first, second)
    return (lighter + 0.05) / (darker + 0.05)


def _assert_static_demo_safety(html: str, tmp_path: Path) -> None:
    assert html.count(CSP_CONTENT) == 1
    assert html.count('http-equiv="Content-Security-Policy"') == 1
    assert "http://" not in html and "https://" not in html
    assert "<link" not in html
    assert "<script src" not in html
    assert "@import" not in html
    assert "innerHTML" not in html
    for forbidden in ("/root/", "/home/", "/tmp/", "C:\\Users\\", "C:\\Program"):
        assert forbidden not in html

    match = _JSON_SCRIPT.search(html)
    assert match is not None
    encoded = match.group(1)
    assert "<" not in encoded and ">" not in encoded
    payload = json.loads(encoded)
    target = payload["target"]
    assert not target.startswith(("/", "~"))
    assert not re.match(r"^[A-Za-z]:[\\/]", target)

    scripts = _JS_SCRIPTS.findall(html)
    assert len(scripts) == 3
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    for index, script in enumerate(scripts):
        script_path = tmp_path / f"brief-demo-script-{index}.js"
        script_path.write_text(script, encoding="utf-8")
        result = subprocess.run(
            [node, "--check", str(script_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0, (index, result.stderr)


def _activate_tab(page, key: str) -> None:
    page.locator(f"#vc-tab-{key}").click()
    assert page.locator(f"#vc-tab-{key}").get_attribute("aria-selected") == "true"
    assert page.locator(f"#vc-panel-{key}").is_visible()
    for other in TAB_KEYS:
        if other != key:
            assert not page.locator(f"#vc-panel-{other}").is_visible()


def _assert_all_tabs_contrast(page) -> None:
    samples: list[dict[str, str]] = []
    for key in TAB_KEYS:
        _activate_tab(page, key)
        if key == "flashcards":
            reveal = page.locator('.vc-flashcard [data-role="reveal"]').first
            if reveal.count() and reveal.get_attribute("aria-expanded") != "true":
                reveal.click()
        samples.extend(
            page.evaluate(
                """() => {
                  function parseColor(value) {
                    const match = value && value.match(/rgba?\\(([^)]+)\\)/);
                    if (!match) return null;
                    const parts = match[1].split(",").map((item) => parseFloat(item));
                    return [parts[0], parts[1], parts[2], parts.length > 3 ? parts[3] : 1];
                  }
                  function effectiveBackground(element) {
                    let node = element;
                    while (node && node.nodeType === 1) {
                      const parsed = parseColor(getComputedStyle(node).backgroundColor);
                      if (parsed && parsed[3] > 0.99) {
                        return `rgb(${parsed[0]}, ${parsed[1]}, ${parsed[2]})`;
                      }
                      node = node.parentElement;
                    }
                    return getComputedStyle(document.body).backgroundColor;
                  }
                  const results = [];
                  const seen = new Set();
                  for (const element of document.querySelectorAll("body *")) {
                    if (["SCRIPT", "STYLE", "OPTION"].includes(element.tagName)) continue;
                    const directText = Array.from(element.childNodes)
                      .filter((node) => node.nodeType === 3)
                      .map((node) => node.textContent.trim())
                      .filter(Boolean)
                      .join(" ");
                    if (!directText) continue;
                    const style = getComputedStyle(element);
                    if (
                      style.display === "none"
                      || style.visibility === "hidden"
                      || parseFloat(style.opacity) === 0
                    ) continue;
                    const rect = element.getBoundingClientRect();
                    if (rect.width <= 0 || rect.height <= 0) continue;
                    const foreground = style.color;
                    const background = effectiveBackground(element);
                    const key = `${foreground}|${background}`;
                    if (seen.has(key)) continue;
                    seen.add(key);
                    results.push({
                      tag: element.tagName,
                      className: String(element.className || ""),
                      text: directText.slice(0, 80),
                      fg: foreground,
                      bg: background
                    });
                  }
                  return results;
                }"""
            )
        )
    assert len(samples) >= 12
    for sample in samples:
        ratio = _contrast(sample["fg"], sample["bg"])
        assert ratio >= 4.5, (sample, ratio)


def _assert_no_document_overflow(page) -> None:
    for width in (1440, 390):
        page.set_viewport_size({"width": width, "height": 900})
        page.wait_for_timeout(80)
        for key in TAB_KEYS:
            _activate_tab(page, key)
            metrics = page.evaluate(
                "({scroll: document.documentElement.scrollWidth, "
                "inner: window.innerWidth, body: document.body.scrollWidth})"
            )
            assert metrics["scroll"] == metrics["inner"], (width, key, metrics)
            assert metrics["body"] <= metrics["inner"], (width, key, metrics)
    page.set_viewport_size({"width": 1440, "height": 900})
    page.wait_for_timeout(50)


@pytest.fixture(scope="module")
def browser():
    sync_api = pytest.importorskip("playwright.sync_api")
    with sync_api.sync_playwright() as playwright:
        instance = playwright.chromium.launch(headless=True)
        try:
            yield instance
        finally:
            instance.close()


def test_demo_brief_live_chromium_audit(browser, tmp_path: Path) -> None:
    html = DEMO_BRIEF.read_text(encoding="utf-8")
    _assert_static_demo_safety(html, tmp_path)

    context = browser.new_context(
        viewport={"width": 1440, "height": 900},
        permissions=["clipboard-read", "clipboard-write"],
    )
    page = context.new_page()
    page_errors: list[str] = []
    console_errors: list[str] = []
    dialogs: list[str] = []
    page.on("pageerror", lambda error: page_errors.append(str(error)))
    page.on(
        "console",
        lambda message: console_errors.append(message.text)
        if message.type == "error"
        else None,
    )
    page.on(
        "dialog",
        lambda dialog: (dialogs.append(dialog.message), dialog.dismiss()),
    )
    page.goto(DEMO_BRIEF.resolve().as_uri(), wait_until="load")

    for key in TAB_KEYS:
        _activate_tab(page, key)
    page.locator("#vc-tab-overview").focus()
    page.keyboard.press("ArrowRight")
    assert page.locator("#vc-tab-tour").get_attribute("aria-selected") == "true"

    _activate_tab(page, "tour")
    first_check = page.locator(".vc-tour-check").first
    first_check.check()
    assert page.locator("#vc-tour-count").text_content() == "1 / 2 complete"
    assert page.locator("#vc-tour-progress").get_attribute("aria-valuenow") == "1"
    page.reload(wait_until="load")
    _activate_tab(page, "tour")
    assert first_check.is_checked()
    assert page.locator("#vc-tour-count").text_content() == "1 / 2 complete"

    tour_key = (
        "vibecheck-brief-tour:"
        + page.locator("#vc-brief-root").get_attribute("data-tour-key")
    )
    page.evaluate(
        "(key) => window.localStorage.setItem(key, 'not-json')", tour_key
    )
    page.reload(wait_until="load")
    _activate_tab(page, "tour")
    assert not first_check.is_checked()

    page.evaluate(
        """(key) => window.localStorage.setItem(
          key,
          JSON.stringify({version: 1, checked: ["1:app.py", "999:../../evil"]})
        )""",
        tour_key,
    )
    page.reload(wait_until="load")
    _activate_tab(page, "tour")
    assert first_check.is_checked()
    assert page.locator(".vc-tour-check:checked").count() == 1

    page.evaluate(
        "(key) => window.localStorage.setItem(key, 'x'.repeat(200001))",
        tour_key,
    )
    page.reload(wait_until="load")
    _activate_tab(page, "tour")
    assert page.locator(".vc-tour-check:checked").count() == 0
    first_check.check()
    page.locator("#vc-tour-reset").click()
    assert page.locator("#vc-tour-count").text_content() == "0 / 2 complete"
    page.reload(wait_until="load")
    _activate_tab(page, "tour")
    assert page.locator(".vc-tour-check:checked").count() == 0

    _activate_tab(page, "flashcards")
    total_cards = page.locator(".vc-flashcard").count()
    assert total_cards >= 10
    page.select_option("#vc-filter-topic", "security")
    visible = page.locator(".vc-flashcard:visible")
    assert 0 < visible.count() < total_cards
    for index in range(visible.count()):
        assert visible.nth(index).get_attribute("data-topic") == "security"
    assert page.locator("#vc-deck-status").text_content() == (
        f"Showing {visible.count()} of {total_cards} cards."
    )
    page.select_option("#vc-filter-difficulty", "core")
    assert page.locator(".vc-flashcard:visible").count() >= 1
    page.select_option("#vc-filter-topic", "all")
    page.select_option("#vc-filter-difficulty", "all")
    page.select_option("#vc-filter-source", "ai")
    assert page.locator(".vc-flashcard:visible").count() == 0
    assert page.locator("#vc-deck-status").text_content() == (
        f"Showing 0 of {total_cards} cards."
    )
    page.select_option("#vc-filter-source", "all")

    reveal = page.locator('.vc-flashcard [data-role="reveal"]').first
    reveal.click()
    assert reveal.get_attribute("aria-expanded") == "true"
    assert reveal.text_content() == "Hide answer"
    answer = page.locator('.vc-flashcard [data-role="answer"]').first
    assert answer.is_visible()
    assert page.locator('[data-role="model-answer"]').first.text_content()
    got_it = page.locator('[data-rating="got_it"]').first
    got_it.click()
    first_card = page.locator(".vc-flashcard").first
    assert first_card.get_attribute("data-self-rating") == "got_it"
    assert got_it.get_attribute("aria-pressed") == "true"
    assert page.locator('[data-role="rating-status"]').first.text_content() == (
        "Rated: Got it"
    )
    assert page.locator(".vc-flashcard").first.get_attribute("data-topic")

    _activate_tab(page, "posture")
    expected_prompt = page.locator("#vc-fix-prompt").text_content()
    assert expected_prompt and "Fix the highest-priority" in expected_prompt
    page.locator("#vc-copy-fix-prompt").click()
    page.wait_for_function(
        "document.querySelector('#vc-copy-status').textContent.includes('Copied')"
    )
    assert page.locator("#vc-copy-fix-prompt").text_content() == "Copied"
    copied = page.evaluate("navigator.clipboard.readText()")
    assert copied.strip() == expected_prompt.strip()

    theme_before = page.locator("html").get_attribute("data-theme")
    assert theme_before in {"light", "dark"}
    _assert_all_tabs_contrast(page)
    page.locator("#vc-theme-toggle").click()
    theme_after = page.locator("html").get_attribute("data-theme")
    assert theme_after in {"light", "dark"}
    assert theme_after != theme_before
    _assert_all_tabs_contrast(page)

    _assert_no_document_overflow(page)
    assert page_errors == []
    assert console_errors == []
    assert dialogs == []
    context.close()
