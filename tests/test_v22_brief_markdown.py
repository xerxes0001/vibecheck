"""Tests for the portable brief Markdown study guide."""

from __future__ import annotations

import sys
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "fixtures" / "v22_brief_html"))

from html_builders import (
    FixtureFlowWalkthrough,
    FixtureLensScorecard,
    FixtureStudyQuestion,
    hostile_brief,
    sample_brief,
)

from vibecheck.export.brief_markdown import render_brief_markdown


def test_markdown_has_all_sections_and_details() -> None:
    text = render_brief_markdown(sample_brief())

    for heading in (
        "## 30-second pitch",
        "## System overview",
        "## Architecture sketch",
        "## Flows",
        "## Guided reading tour",
        "## Interview questions",
        "## Production posture",
    ):
        assert heading in text
    assert text.startswith("# VibeCheck Brief — messy-app\n")
    assert "schema 2.2 · mode interview · AI completed · incomplete false" in text
    assert "```mermaid" in text
    assert "<details>" in text and "<summary>Show answer</summary>" in text
    assert "| lens | status | score | findings | top rules |" in text
    assert "- [ ] 1. `app.py` (api)" in text
    assert "AI-generated — validate before relying on it." in text
    assert "## AI-generated sections" in text
    assert "## Warnings" in text
    assert text.endswith("\n")


def test_markdown_escapes_hostile_content() -> None:
    text = render_brief_markdown(hostile_brief())

    assert "</script><script>alert(1)</script>" not in text
    assert "<img src=x onerror=alert(1)>" not in text
    assert "&lt;script&gt;" in text
    assert "AKIA1234567890B3VC" not in text
    assert "1234567890" not in text
    assert "sk-1234567890abcdef1234567890abcdef" not in text
    assert text.count("<details>") == text.count("</details>")
    assert text.count("<details>") == 1
    assert "<summary>Show answer</summary>" in text


def test_markdown_honest_empty_sections_and_no_mermaid() -> None:
    empty = replace(
        sample_brief(),
        flows=(),
        questions=(),
        reading_tour=(),
        mermaid="",
        ai_sections={},
        warnings=(),
        ai_enriched=False,
    )

    text = render_brief_markdown(empty)

    assert "## Architecture sketch" not in text
    assert "_No request flows were detected._" in text
    assert "_No study questions were generated._" in text
    assert "_No reading tour steps were generated._" in text
    assert "## AI-generated sections" not in text
    assert "## Warnings" not in text
    assert text.endswith("\n")


def test_markdown_escapes_table_pipes_and_safe_code_fences() -> None:
    report = sample_brief()
    report = replace(
        report,
        posture=replace(
            report.posture,
            lens_scorecards=(
                FixtureLensScorecard(
                    lens="ops|prod",
                    title="Ops | Prod",
                    status="warn",
                    score=60,
                    finding_count=1,
                    top_rules=("rule|pipe",),
                ),
            ),
        ),
        flows=(
            FixtureFlowWalkthrough(
                id="f1",
                title="Backtick ``` path",
                steps=("Read ```` weird file",),
                risk="fix_soon",
            ),
        ),
        questions=(
            FixtureStudyQuestion(
                id="q1",
                topic="security",
                difficulty="deep_dive",
                grounded_files=("src/````name.py",),
                question="Does `code` | table stay escaped?",
            ),
        ),
    )

    text = render_brief_markdown(report)

    assert "Ops \\| Prod" not in text or "ops\\|prod" in text
    assert "ops\\|prod" in text
    assert "rule\\|pipe" in text
    assert "| ops\\|prod | warn | 60 | 1 | rule\\|pipe |" in text
    assert "`````" in text
    assert "src/````name.py" in text
    assert "Does `code` \\| table stay escaped?" in text


def test_markdown_ai_sections_and_refs_are_labelled() -> None:
    report = replace(
        sample_brief(),
        ai_sections={
            "overview": "Overview AI text.",
            "interview": "Interview AI text.",
        },
    )

    text = render_brief_markdown(report)

    assert "### AI overview" in text
    assert "Overview AI text." in text
    assert "### AI interview" in text
    assert "Interview AI text." in text
    assert "_AI-generated — validate before relying on it._" in text
