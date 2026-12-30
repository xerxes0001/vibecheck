"""Server-rendered sections for the self-contained HTML study deck."""

from __future__ import annotations

from enum import Enum

from vibecheck.report._assets import copy_button, escape_attr, escape_text


def value(item: object) -> str:
    if isinstance(item, Enum):
        return str(item.value)
    return "" if item is None else str(item)


def attr(item: object) -> str:
    return escape_attr(value(item), redact=True)


def text(item: object) -> str:
    return escape_text(value(item), redact=True)


def list_html(items: object, empty: str, *, class_name: str = "") -> str:
    values = [item for item in (items or ()) if value(item).strip()]
    if not values:
        return f'<p class="vc-muted">{escape_text(empty)}</p>'
    class_attr = f' class="{escape_attr(class_name)}"' if class_name else ""
    rendered = "".join(f"<li>{text(item)}</li>" for item in values)
    return f"<ul{class_attr}>{rendered}</ul>"


def section(title: str, inner: str, *, level: int = 3) -> str:
    return f'<section class="vc-section"><h{level}>{escape_text(title)}</h{level}>{inner}</section>'


def render_flows(brief: object) -> str:
    flows = tuple(getattr(brief, "flows", ()) or ())
    if not flows:
        return (
            '<div id="vc-flow-list" class="vc-card-list">'
            '<p class="vc-muted">No request flows were detected.</p></div>'
        )
    cards: list[str] = []
    for flow in flows:
        risk = value(getattr(flow, "risk", None)) or "none"
        if risk not in {"fix_now", "fix_soon", "minor"}:
            risk = "none"
        method = value(getattr(flow, "method", ""))
        path = value(getattr(flow, "path", ""))
        route = f"{method} {path}".strip()
        auth = value(getattr(flow, "auth_status", "unknown")) or "unknown"
        env_vars = tuple(getattr(flow, "env_vars", ()) or ())
        risks = tuple(getattr(flow, "risks", ()) or ())
        steps = tuple(getattr(flow, "steps", ()) or ())
        step_html = "".join(f"<li>{text(step)}</li>" for step in steps)
        env_html = (
            f'<p class="vc-meta-line"><strong>Env:</strong> {text(", ".join(value(v) for v in env_vars))}</p>'
            if env_vars
            else ""
        )
        risk_html = (
            f'<p class="vc-meta-line"><strong>Risks:</strong> {text(" ".join(value(v) for v in risks))}</p>'
            if risks
            else ""
        )
        cards.append(
            f'<article class="vc-flow-card" data-flow-id="{attr(getattr(flow, "id", ""))}" '
            f'data-risk="{attr(risk)}">'
            f'<header class="vc-card-head"><h4>{text(getattr(flow, "title", "") or route or "Flow")}</h4>'
            f'<span class="vc-badge vc-risk-{attr(risk)}">{text(risk)}</span></header>'
            f'<p class="vc-meta-line"><strong>Route:</strong> {text(route or "none")} '
            f'· <strong>Auth:</strong> {text(auth)}</p>{env_html}{risk_html}'
            f'<ol class="vc-flow-steps">{step_html}</ol></article>'
        )
    return f'<div id="vc-flow-list" class="vc-card-list">{"".join(cards)}</div>'


def render_overview_panel(brief: object) -> str:
    overview = getattr(brief, "overview", None)
    pitch = text(getattr(overview, "elevator_pitch", "") or "No elevator pitch is available.")
    stack = list_html(getattr(overview, "stack", ()), "No stack languages were detected.", class_name="vc-chip-list")
    layers = list_html(getattr(overview, "layer_inventory", ()), "No layers were detected.", class_name="vc-chip-list")
    entrypoints = list_html(getattr(overview, "entrypoints", ()), "No entrypoints were detected.", class_name="vc-chip-list")
    services = list_html(getattr(overview, "external_services", ()), "No external services were detected.", class_name="vc-chip-list")
    env_contract = list_html(getattr(overview, "env_contract_summary", ()), "No environment variables were detected.")
    pattern = text(getattr(overview, "architecture_pattern", "") or "Unknown architecture pattern")
    pitch_html = section("30-second pitch", f'<p id="vc-pitch" class="vc-pitch">{pitch}</p>', level=2)
    overview_html = (
        '<div class="vc-overview-grid">'
        f"<div><h4>Architecture pattern</h4><p>{pattern}</p></div>"
        f'<div><h4>Stack</h4><div id="vc-stack">{stack}</div></div>'
        f'<div><h4>Layers</h4><div id="vc-layers">{layers}</div></div>'
        f'<div><h4>Entrypoints</h4><div id="vc-entrypoints">{entrypoints}</div></div>'
        f'<div><h4>External services</h4><div id="vc-external-services">{services}</div></div>'
        f'<div><h4>Env contract</h4><div id="vc-env-contract">{env_contract}</div></div>'
        "</div>"
    )
    return (
        '<section id="vc-panel-overview" class="vc-panel" role="tabpanel" '
        'aria-labelledby="vc-tab-overview" tabindex="0">'
        f"{pitch_html}"
        f'{section("System overview", overview_html, level=2)}'
        f'{section("Request flows", render_flows(brief), level=2)}'
        "</section>"
    )


def render_tour_panel(brief: object) -> str:
    steps = tuple(getattr(brief, "reading_tour", ()) or ())
    count = len(steps)
    items: list[str] = []
    for index, step in enumerate(steps):
        step_number = value(getattr(step, "step", index + 1))
        file_name = value(getattr(step, "file", ""))
        layer = value(getattr(step, "layer", ""))
        details: list[str] = []
        for label, attribute in (
            ("Owns", "what_it_owns"),
            ("Callers", "upstream_callers"),
            ("Targets", "downstream_targets"),
            ("Env", "env_vars"),
            ("Risks", "key_risks"),
        ):
            item = getattr(step, attribute, ())
            if isinstance(item, str):
                rendered = text(item)
            else:
                rendered = text(", ".join(value(entry) for entry in (item or ())))
            if rendered:
                details.append(f'<li><strong>{escape_text(label)}:</strong> {rendered}</li>')
        prompt = text(getattr(step, "check_understanding_prompt", ""))
        if prompt:
            details.append(f'<li class="vc-check-prompt"><strong>Check:</strong> {prompt}</li>')
        items.append(
            f'<li class="vc-tour-item" data-step="{attr(step_number)}" data-file="{attr(file_name)}">'
            f'<label class="vc-tour-label"><input type="checkbox" class="vc-tour-check" '
            f'data-step="{attr(step_number)}" data-file="{attr(file_name)}" '
            f'aria-label="Mark step {attr(step_number)} complete: {attr(file_name)}">'
            f'<span><strong>{text(step_number)}.</strong> <code class="vc-code">{text(file_name)}</code> '
            f'<span class="vc-badge">{text(layer)}</span></span></label>'
            f'<p class="vc-tour-why">{text(getattr(step, "why_read_first", ""))}</p>'
            f'<ul class="vc-tour-details">{"".join(details)}</ul></li>'
        )
    list_markup = (
        f'<ol id="vc-reading-tour" class="vc-tour-list">{"".join(items)}</ol>'
        if items
        else (
            '<div id="vc-reading-tour" class="vc-tour-list">'
            '<p class="vc-muted">No reading tour steps were generated.</p></div>'
        )
    )
    intro = '<p class="vc-muted">Check off each file as you understand its role. Progress is stored in this browser only.</p>'
    tour = section("Guided reading tour", intro + list_markup, level=2)
    controls = (
        f'<div class="vc-tour-controls"><span id="vc-tour-count" class="vc-muted">0 / {count} complete</span>'
        f'<div id="vc-tour-progress" class="vc-progress" role="progressbar" aria-label="Reading tour progress" '
        f'aria-valuemin="0" aria-valuemax="{count}" aria-valuenow="0"><span class="vc-progress-fill"></span></div>'
        '<button type="button" id="vc-tour-reset" class="vc-btn">Reset progress</button></div>'
    )
    return (
        '<section id="vc-panel-tour" class="vc-panel" role="tabpanel" '
        'aria-labelledby="vc-tab-tour" tabindex="0" hidden>'
        f"{tour}{controls}</section>"
    )


def render_flashcards_panel(brief: object) -> str:
    questions = tuple(getattr(brief, "questions", ()) or ())
    topics = ("architecture", "data_flow", "security", "failure_modes", "tradeoffs", "operations")
    difficulties = ("core", "deep_dive", "curveball")
    sources = ("deterministic", "ai")
    topic_options = '<option value="all">All topics</option>' + "".join(
        f'<option value="{escape_attr(item)}">{escape_text(item.replace("_", " "))}</option>'
        for item in topics
    )
    difficulty_options = '<option value="all">All difficulties</option>' + "".join(
        f'<option value="{escape_attr(item)}">{escape_text(item.replace("_", " "))}</option>'
        for item in difficulties
    )
    source_options = '<option value="all">All sources</option>' + "".join(
        f'<option value="{escape_attr(item)}">{escape_text(item.title())}</option>' for item in sources
    )
    cards: list[str] = []
    for index, question in enumerate(questions):
        topic = value(getattr(question, "topic", "architecture"))
        difficulty = value(getattr(question, "difficulty", "core"))
        source = value(getattr(question, "source", "deterministic"))
        grounded_files = tuple(getattr(question, "grounded_files", ()) or ())
        grounded_routes = tuple(getattr(question, "grounded_routes", ()) or ())
        refs = "".join(
            f'<li><code class="vc-code">{text(ref)}</code></li>'
            for ref in (*grounded_files, *grounded_routes)
        )
        gap = text(getattr(question, "honest_gap_note", ""))
        answer_id = f"vc-answer-{index}"
        cards.append(
            f'<article class="vc-flashcard" data-question-id="{attr(getattr(question, "id", ""))}" '
            f'data-topic="{attr(topic)}" data-difficulty="{attr(difficulty)}" data-source="{attr(source)}">'
            f'<div class="vc-badge-row"><span class="vc-badge">{text(topic.replace("_", " "))}</span>'
            f'<span class="vc-badge">{text(difficulty.replace("_", " "))}</span>'
            f'<span class="vc-badge">{text(source)}</span></div>'
            f'<p class="vc-question" data-role="question">{text(getattr(question, "question", ""))}</p>'
            f'<ul class="vc-refs" data-role="refs">{refs}</ul>'
            f'<button type="button" class="vc-btn" data-role="reveal" aria-expanded="false" '
            f'aria-controls="{escape_attr(answer_id)}">Reveal answer</button>'
            f'<div id="{escape_attr(answer_id)}" class="vc-answer" data-role="answer" hidden>'
            f'<h4>What it tests</h4><p data-role="what-it-tests">{text(getattr(question, "what_it_tests", ""))}</p>'
            f'<h4>Model answer</h4><p data-role="model-answer">{text(getattr(question, "model_answer", ""))}</p>'
            f'<h4>Honest gap note</h4><p data-role="gap-note">{gap or "No gap note recorded."}</p>'
            f'<h4>Follow-up</h4><p data-role="follow-up">{text(getattr(question, "follow_up", ""))}</p>'
            '<div class="vc-rating" role="group" aria-label="Self rating">'
            '<span class="vc-muted">Rate yourself:</span>'
            '<button type="button" class="vc-btn" data-rating="got_it" aria-pressed="false">Got it</button>'
            '<button type="button" class="vc-btn" data-rating="review" aria-pressed="false">Review again</button>'
            '<button type="button" class="vc-btn" data-rating="skip" aria-pressed="false">Skip</button>'
            '<span data-role="rating-status" aria-live="polite"></span></div>'
            "</div></article>"
        )
    deck = (
        f'<div id="vc-question-deck" class="vc-card-list">{"".join(cards)}</div>'
        if cards
        else (
            '<div id="vc-question-deck" class="vc-card-list">'
            '<p class="vc-muted">No study questions are available yet.</p></div>'
        )
    )
    filters = (
        '<div class="vc-filters">'
        f'<label>Topic <select id="vc-filter-topic">{topic_options}</select></label>'
        f'<label>Difficulty <select id="vc-filter-difficulty">{difficulty_options}</select></label>'
        f'<label>Source <select id="vc-filter-source">{source_options}</select></label>'
        f'<p id="vc-deck-status" class="vc-muted" aria-live="polite">Showing {len(cards)} of {len(cards)} cards.</p>'
        "</div>"
    )
    content = filters + deck
    return (
        '<section id="vc-panel-flashcards" class="vc-panel" role="tabpanel" '
        'aria-labelledby="vc-tab-flashcards" tabindex="0" hidden>'
        f'{section("Interview questions", content, level=2)}'
        "</section>"
    )


def render_posture_panel(brief: object) -> str:
    posture = getattr(brief, "posture", None)
    readiness = getattr(posture, "deploy_readiness", None)
    state = value(getattr(readiness, "state", "FIX BEFORE LAUNCH"))
    label = value(getattr(readiness, "label", "FIX BEFORE LAUNCH"))
    reasons = tuple(getattr(readiness, "reasons", ()) or ())
    cards: list[str] = []
    for card in tuple(getattr(posture, "lens_scorecards", ()) or ()):
        lens = value(getattr(card, "lens", ""))
        status = value(getattr(card, "status", ""))
        score = value(getattr(card, "score", 0))
        title = value(getattr(card, "title", lens))
        findings = value(getattr(card, "finding_count", 0))
        rules = ", ".join(value(item) for item in (getattr(card, "top_rules", ()) or ()))
        rationale = text(getattr(card, "rationale", ""))
        cards.append(
            f'<article class="vc-scorecard" data-lens="{attr(lens)}" data-status="{attr(status)}" '
            f'data-score="{attr(score)}"><h4>{text(title or lens)}</h4>'
            f'<p class="vc-score-value">{text(score)} <span class="vc-badge">{text(status)}</span></p>'
            f'<p class="vc-muted">{text(findings)} finding(s)</p>'
            f'{"<p class=vc-muted>" + rationale + "</p>" if rationale else ""}'
            f'{"<p class=vc-muted>Top rules: " + text(rules) + "</p>" if rules else ""}</article>'
        )
    scorecards = (
        f'<div id="vc-scorecards" class="vc-scorecard-grid">{"".join(cards)}</div>'
        if cards
        else '<div id="vc-scorecards"><p class="vc-muted">No lens scorecards were available for this run.</p></div>'
    )
    gaps = tuple(getattr(posture, "gaps", ()) or ())
    next_steps = tuple(getattr(posture, "next_steps", ()) or ())
    fix_parts = [
        "Fix the highest-priority VibeCheck brief gaps for " + value(getattr(brief, "target", "this repository"))
        + " without weakening tests or hiding findings.",
    ]
    if next_steps:
        fix_parts.append("Priority next steps: " + "; ".join(value(item) for item in next_steps[:3]))
    if gaps:
        fix_parts.append("Honest gaps: " + "; ".join(value(item) for item in gaps[:5]))
    fix_prompt = "\n".join(fix_parts)
    copy = copy_button(target_id="vc-fix-prompt", label="Copy fix prompt").replace(
        "<button ", '<button id="vc-copy-fix-prompt" ', 1
    )
    readiness_html = (
        f'<div id="vc-readiness" class="vc-readiness" data-state="{attr(state)}">'
        f"<strong>{text(label)}</strong>{list_html(reasons, 'No readiness reasons were recorded.')}</div>"
    )
    strengths_html = list_html(getattr(posture, "strengths", ()), "No strengths were identified.", class_name="vc-list")
    gaps_html = section("Honest gaps", list_html(gaps, "No gaps recorded."), level=3)
    next_html = section("Next steps", list_html(next_steps, "No next steps recorded."), level=3)
    fix_box = (
        f'<div class="vc-fix-prompt-box">{copy}'
        f'<pre id="vc-fix-prompt" class="vc-code-block" hidden>{escape_text(fix_prompt, redact=True)}</pre>'
        '<span id="vc-copy-status" class="vc-muted" aria-live="polite"></span></div>'
    )
    return (
        '<section id="vc-panel-posture" class="vc-panel" role="tabpanel" '
        'aria-labelledby="vc-tab-posture" tabindex="0" hidden>'
        f'{section("Production posture", readiness_html + scorecards, level=2)}'
        f'<div id="vc-strengths">{section("Strengths", strengths_html, level=3)}</div>'
        f'<div id="vc-gaps">{gaps_html}</div>'
        f'<div id="vc-next-steps">{next_html}</div>'
        f"{fix_box}</section>"
    )


def render_ai_block(brief: object) -> str:
    sections = getattr(brief, "ai_sections", {}) or {}
    ai_status = getattr(brief, "ai_status", None)
    warnings = tuple(getattr(ai_status, "warnings", ()) if ai_status else ())
    if not (getattr(brief, "ai_enriched", False) or sections):
        return ""
    state = value(getattr(ai_status, "state", "disabled"))
    rendered_sections = "".join(
        f'<h4>{text(str(key).title())}</h4><p>{text(item)}</p>'
        for key, item in sorted(sections.items())
    )
    warnings_html = (
        f'<div id="vc-ai-warnings" class="vc-warning">{list_html(warnings, "")}</div>'
        if warnings
        else '<div id="vc-ai-warnings"></div>'
    )
    return (
        f'<section id="vc-ai-section" class="vc-section vc-ai-section" data-ai-state="{attr(state)}">'
        '<h2>AI-generated — validate before relying on it</h2>'
        f'<div id="vc-ai-content">{rendered_sections or "<p class=vc-muted>No AI section text was returned.</p>"}</div>'
        f"{warnings_html}</section>"
    )


__all__ = [
    "render_ai_block",
    "render_flashcards_panel",
    "render_flows",
    "render_overview_panel",
    "render_posture_panel",
    "render_tour_panel",
]
