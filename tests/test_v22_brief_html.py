"""Tests for the self-contained 4-tab HTML study deck."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent / "fixtures" / "v22_brief_html"))

from html_builders import hostile_brief, sample_brief

from vibecheck.report.brief_html import render_brief_html


def test_brief_html_has_four_tabs_and_safe_embedded_json() -> None:
    page = render_brief_html(sample_brief())

    for element_id in (
        "vc-tabs",
        "vc-panel-overview",
        "vc-panel-tour",
        "vc-panel-flashcards",
        "vc-panel-posture",
        "vc-brief-data",
        "vc-brief-root",
        "vc-brief-title",
        "vc-brief-target",
        "vc-brief-meta",
        "vc-brief-status",
        "vc-brief-incomplete",
        "vc-theme-toggle",
        "vc-pitch",
        "vc-stack",
        "vc-layers",
        "vc-entrypoints",
        "vc-external-services",
        "vc-env-contract",
        "vc-flow-list",
        "vc-reading-tour",
        "vc-tour-progress",
        "vc-tour-reset",
        "vc-question-deck",
        "vc-filter-topic",
        "vc-filter-difficulty",
        "vc-filter-source",
        "vc-deck-status",
        "vc-readiness",
        "vc-scorecards",
        "vc-strengths",
        "vc-gaps",
        "vc-next-steps",
        "vc-copy-fix-prompt",
        "vc-fix-prompt",
        "vc-copy-status",
        "vc-ai-section",
        "vc-ai-content",
        "vc-ai-warnings",
    ):
        assert f'id="{element_id}"' in page

    assert 'data-schema="2.2"' in page
    assert 'data-mode="interview"' in page
    assert 'data-ai="true"' in page
    assert 'data-incomplete="false"' in page
    assert re.search(r'data-tour-key="[0-9a-f]{12}"', page)
    assert "default-src 'none'" in page
    assert "http://" not in page and "https://" not in page
    assert "<link" not in page
    assert "vibecheck-brief-tour:" in page
    assert 'data-copy-target="vc-fix-prompt"' in page
    assert "aria-live=" in page
    assert 'role="tablist"' in page
    assert 'role="tab"' in page
    assert 'role="tabpanel"' in page

    active = re.search(r'id="vc-tab-overview"[^>]*aria-selected="true"', page)
    assert active is not None
    assert re.search(r'id="vc-panel-tour"[^>]*hidden', page)
    assert re.search(r'id="vc-panel-flashcards"[^>]*hidden', page)
    assert re.search(r'id="vc-panel-posture"[^>]*hidden', page)

    assert 'class="vc-flow-card"' in page
    assert 'data-risk="fix_now"' in page
    assert '<ol class="vc-flow-steps">' in page
    assert 'class="vc-tour-item"' in page or 'class="vc-tour-item ' in page
    assert 'class="vc-tour-check"' in page
    assert 'role="progressbar"' in page
    assert 'aria-valuemax="2"' in page and 'aria-valuenow="0"' in page
    assert 'class="vc-flashcard' in page
    assert 'data-question-id="q:det:data_flow:11111111"' in page
    assert 'data-topic="data_flow"' in page
    assert 'data-difficulty="core"' in page
    assert 'data-source="deterministic"' in page
    assert 'data-role="reveal"' in page
    assert 'data-role="answer"' in page
    assert 'data-rating="got_it"' in page
    assert 'data-rating="review"' in page
    assert 'data-rating="skip"' in page
    assert 'data-role="rating-status"' in page
    assert page.count('class="vc-scorecard"') == 4
    assert 'data-lens="architecture"' in page
    assert 'data-status="pass"' in page
    assert "AI-generated — validate before relying on it" in page
    assert "innerHTML" not in page

    payload_match = re.search(
        r'<script type="application/json" id="vc-brief-data">(.*?)</script>',
        page,
        flags=re.DOTALL,
    )
    assert payload_match is not None
    embedded = json.loads(payload_match.group(1))
    assert embedded["schema_version"] == "2.2"
    assert embedded["target"] == "messy-app"


def test_brief_html_escapes_hostile_values() -> None:
    page = render_brief_html(hostile_brief())

    assert "</script><script>alert(1)</script>" not in page
    assert "<img src=x onerror=alert(1)>" not in page
    assert '<img src=x' not in page
    assert "&#8232;" in page
    assert "AKIA1234567890B3VC" not in page
    assert "1234567890" not in page
    assert "sk-1234567890abcdef1234567890abcdef" not in page
    assert 'ff" onclick="alert(1)' not in page
    assert page.count('http-equiv="Content-Security-Policy"') == 1
    payload_match = re.search(
        r'<script type="application/json" id="vc-brief-data">(.*?)</script>',
        page,
        flags=re.DOTALL,
    )
    assert payload_match is not None
    encoded = payload_match.group(1)
    assert "<" not in encoded and ">" not in encoded
    json.loads(encoded)


def test_brief_html_honest_empty_and_incomplete_states() -> None:
    empty = sample_brief().__class__(
        incomplete=True,
        target="bare-app",
        flows=(),
        reading_tour=(),
        questions=(),
        ai_enriched=False,
        ai_sections={},
    )

    page = render_brief_html(empty, title="Custom <title>")

    assert 'data-incomplete="true"' in page
    assert "<title>Custom &lt;title&gt;</title>" in page
    assert 'id="vc-brief-incomplete"' in page
    assert re.search(r'id="vc-brief-incomplete"(?![^>]*hidden)', page)
    assert "No request flows were detected." in page
    assert "No study questions are available yet." in page
    for element_id in ("vc-flow-list", "vc-reading-tour", "vc-question-deck"):
        assert f'id="{element_id}"' in page
    assert 'id="vc-ai-section"' not in page
    assert re.search(r'id="vc-panel-tour"[^>]*hidden', page)


def test_brief_html_css_is_self_contained_and_responsive() -> None:
    page = render_brief_html(sample_brief())

    assert "@media (max-width: 720px)" in page or "@media (max-width: 760px)" in page
    assert "overflow-x: auto" in page
    assert "--danger:" in page and "--ok-bg:" in page
    assert "prefers-reduced-motion" in page
    assert "overflow-wrap: anywhere" in page
    assert "@import" not in page
    assert "<iframe" not in page
    assert "<object" not in page


@pytest.mark.parametrize(
    "marker",
    [
        "ArrowLeft",
        "ArrowRight",
        "Home",
        "End",
        "localStorage",
        "vc-tour-check",
        "data-rating",
    ],
)
def test_brief_html_script_contract(marker: str) -> None:
    page = render_brief_html(sample_brief())
    assert marker in page
