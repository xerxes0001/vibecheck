"""Self-contained four-tab HTML study deck for a BriefReport 2.2."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import fields, is_dataclass
from enum import Enum
from typing import Any

from vibecheck.models import model_to_dict
from vibecheck.redaction import redact_payload
from vibecheck.report._assets import (
    base_document,
    clipboard_script,
    escape_attr,
    escape_text,
    json_script_element,
    theme_script,
)
from vibecheck.report._brief_html_assets import BRIEF_EXTRA_CSS, brief_deck_script
from vibecheck.report._brief_html_sections import (
    render_ai_block,
    render_flashcards_panel,
    render_overview_panel,
    render_posture_panel,
    render_tour_panel,
)
from vibecheck.report._brief_html_sections import value as _value


def _bool_attr(item: object) -> str:
    return "true" if bool(item) else "false"


def _json_value(item: object) -> Any:
    if item is None or isinstance(item, (bool, int, float, str)):
        return item
    if isinstance(item, Enum):
        return item.value
    if is_dataclass(item) and not isinstance(item, type):
        return {field.name: _json_value(getattr(item, field.name)) for field in fields(item)}
    if isinstance(item, Mapping):
        return {str(key): _json_value(entry) for key, entry in item.items()}
    if isinstance(item, (list, tuple, set, frozenset)):
        return [_json_value(entry) for entry in item]
    return str(item)


def _brief_payload(brief: object) -> dict[str, Any]:
    payload: Any = None
    try:
        from vibecheck.brief.models import brief_to_dict
    except ImportError:
        brief_to_dict = None
    if brief_to_dict is not None:
        try:
            payload = brief_to_dict(brief)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            payload = None
    if payload is None:
        payload = _json_value(brief)
    redacted = redact_payload(payload)
    return redacted if isinstance(redacted, dict) else model_to_dict(payload)


def _tour_key(brief: object) -> str:
    paths = sorted(
        {
            _value(getattr(step, "file", ""))
            for step in getattr(brief, "reading_tour", ()) or ()
            if getattr(step, "file", "")
        }
    )
    digest = hashlib.sha256("\n".join(paths).encode("utf-8")).hexdigest()
    return digest[:12]


def render_brief_html(
    brief: object,
    *,
    title: str = "VibeCheck Study Brief",
) -> str:
    """Render a BriefReport 2.2 as a self-contained four-tab HTML deck."""
    target = escape_text(_value(getattr(brief, "target", "")) or "project", redact=True)
    mode = _value(getattr(brief, "mode", "overview")) or "overview"
    schema = _value(getattr(brief, "schema_version", "2.2")) or "2.2"
    ai_status = getattr(brief, "ai_status", None)
    ai_state = _value(getattr(ai_status, "state", "disabled"))
    incomplete = bool(getattr(brief, "incomplete", False))
    tour_key = _tour_key(brief)
    tabs = (
        ("overview", "Overview"),
        ("tour", "Reading tour"),
        ("flashcards", "Flashcards"),
        ("posture", "Posture"),
    )
    tab_buttons = "".join(
        f'<button type="button" id="vc-tab-{key}" class="vc-tab" role="tab" '
        f'aria-selected="{"true" if index == 0 else "false"}" aria-controls="vc-panel-{key}" '
        f'data-tab="{key}" tabindex="{"0" if index == 0 else "-1"}">{escape_text(label)}</button>'
        for index, (key, label) in enumerate(tabs)
    )
    incomplete_html = (
        '<div id="vc-brief-incomplete" class="vc-error-banner" role="status">'
        "This brief is incomplete because one or more inputs were incomplete.</div>"
        if incomplete
        else '<div id="vc-brief-incomplete" class="vc-error-banner" hidden></div>'
    )
    header = (
        '<header class="vc-header"><div>'
        f'<h1 id="vc-brief-title">{escape_text(title, redact=True)}</h1>'
        f'<p class="vc-meta">Target: <strong id="vc-brief-target">{target}</strong></p>'
        f'<p id="vc-brief-meta" class="vc-meta">schema {escape_text(schema, redact=True)} '
        f'· {escape_text(mode, redact=True)} mode · AI {escape_text(ai_state, redact=True)} '
        f'· incomplete {_bool_attr(incomplete)}</p>'
        '<p id="vc-brief-status" class="vc-muted" aria-live="polite"></p>'
        f"{incomplete_html}</div>"
        '<button type="button" id="vc-theme-toggle" data-theme-toggle aria-pressed="false">Dark mode</button>'
        "</header>"
    )
    body = (
        f'<main id="vc-brief-root" class="vc-shell" data-schema="{escape_attr(schema, redact=True)}" '
        f'data-mode="{escape_attr(mode, redact=True)}" data-ai="{_bool_attr(getattr(brief, "ai_enriched", False))}" '
        f'data-incomplete="{_bool_attr(incomplete)}" data-tour-key="{escape_attr(tour_key)}">'
        f"{header}"
        f'<div id="vc-tabs" class="vc-tabs" role="tablist" aria-label="Study deck sections">{tab_buttons}</div>'
        f"{render_overview_panel(brief)}"
        f"{render_tour_panel(brief)}"
        f"{render_flashcards_panel(brief)}"
        f"{render_posture_panel(brief)}"
        f"{render_ai_block(brief)}"
        f"{json_script_element('vc-brief-data', _brief_payload(brief))}"
        "</main>"
    )
    return base_document(
        title=title,
        body=body,
        extra_css=BRIEF_EXTRA_CSS,
        scripts=(
            theme_script(),
            brief_deck_script(tour_key),
            clipboard_script(status_element_id="vc-copy-status"),
        ),
        skip_href="#vc-brief-root",
        skip_label="Skip to study deck",
    )


__all__ = ["render_brief_html"]
