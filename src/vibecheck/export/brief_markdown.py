"""Portable Markdown study guide for a BriefReport 2.2."""

from __future__ import annotations

import re
from enum import Enum

from vibecheck.redaction import redact_text


def _value(value: object) -> str:
    if isinstance(value, Enum):
        return str(value.value)
    return "" if value is None else str(value)


def _md(value: object, *, redact: bool = True) -> str:
    text = _value(value)
    if redact:
        text = redact_text(text)
    return (
        text.replace("\\", "\\\\")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("|", "\\|")
        .replace("\r", " ")
    )


def _code(value: object) -> str:
    text = (
        redact_text(_value(value))
        .replace("\r", " ")
        .replace("\n", " ")
        .replace("\\", "\\\\")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("|", "\\|")
    )
    longest = max((len(match.group(0)) for match in re.finditer(r"`+", text)), default=0)
    fence = "`" * (longest + 1)
    needs_padding = text.startswith(("`", " ")) or text.endswith(("`", " "))
    padded = f" {text} " if needs_padding else text
    return f"{fence}{padded}{fence}"


def _fenced(value: object, language: str = "") -> str:
    text = redact_text(_value(value))
    if language == "mermaid":
        text = re.sub(r"<(?!br/>)([^>]*)>", r"&lt;\1&gt;", text)
    else:
        text = text.replace("<", "&lt;")
    longest = max((len(match.group(0)) for match in re.finditer(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}{language}\n{text.rstrip()}\n{fence}"


def _bullets(items: object, empty: str, *, redact: bool = True) -> str:
    values = [item for item in (items or ()) if _value(item).strip()]
    if not values:
        return f"_{empty}_"
    return "\n".join(f"- {_md(item, redact=redact)}" for item in values)


def _overview_section(brief: object) -> str:
    overview = getattr(brief, "overview", None)
    rows = [
        ("Stack", getattr(overview, "stack", ())),
        ("Architecture pattern", getattr(overview, "architecture_pattern", "")),
        ("Layer inventory", getattr(overview, "layer_inventory", ())),
        ("Entrypoints", getattr(overview, "entrypoints", ())),
        ("External services", getattr(overview, "external_services", ())),
        ("Env contract", getattr(overview, "env_contract_summary", ())),
    ]
    lines: list[str] = []
    for label, value in rows:
        if isinstance(value, str):
            rendered = _md(value) if value else "unknown"
        else:
            values = [_md(item) for item in (value or ())]
            rendered = ", ".join(values) if values else "none detected"
        lines.append(f"- **{label}:** {rendered}")
    pitch = _md(getattr(overview, "elevator_pitch", "") or "No elevator pitch is available.")
    return f"## 30-second pitch\n\n{pitch}\n\n## System overview\n\n" + "\n".join(lines)


def _architecture_section(brief: object) -> str:
    mermaid = _value(getattr(brief, "mermaid", ""))
    if not mermaid.strip():
        return ""
    return "## Architecture sketch\n\n" + _fenced(mermaid, "mermaid")


def _flows_section(brief: object) -> str:
    flows = tuple(getattr(brief, "flows", ()) or ())
    if not flows:
        return "## Flows\n\n_No request flows were detected._"
    parts = ["## Flows"]
    for index, flow in enumerate(flows, start=1):
        title = _md(getattr(flow, "title", "") or f"Flow {index}")
        method = _md(getattr(flow, "method", ""))
        path = _md(getattr(flow, "path", ""))
        route = f" — {_code(f'{method} {path}'.strip())}" if (method or path) else ""
        lines = [f"### {index}. {title}{route}", ""]
        lines.append(f"- **Auth:** {_md(getattr(flow, 'auth_status', 'unknown'))}")
        risk = _value(getattr(flow, "risk", None))
        if risk:
            lines.append(f"- **Risk:** {_md(risk)}")
        env_vars = tuple(getattr(flow, "env_vars", ()) or ())
        if env_vars:
            lines.append("- **Env:** " + ", ".join(_code(item) for item in env_vars))
        risks = tuple(getattr(flow, "risks", ()) or ())
        if risks:
            lines.append("- **Risks:** " + "; ".join(_md(item) for item in risks))
        steps = tuple(getattr(flow, "steps", ()) or ())
        if steps:
            lines.append("")
            lines.extend(f"{position}. {_md(step)}" for position, step in enumerate(steps, start=1))
        else:
            lines.append("")
            lines.append("_No steps were recorded for this flow._")
        parts.append("\n".join(lines))
    return "\n\n".join(parts)


def _tour_section(brief: object) -> str:
    steps = tuple(getattr(brief, "reading_tour", ()) or ())
    if not steps:
        return "## Guided reading tour\n\n_No reading tour steps were generated._"
    lines = ["## Guided reading tour", ""]
    for index, step in enumerate(steps, start=1):
        number = _value(getattr(step, "step", index))
        file_name = _code(getattr(step, "file", ""))
        layer = _md(getattr(step, "layer", ""))
        why = _md(getattr(step, "why_read_first", ""))
        lines.append(f"- [ ] {number}. {file_name} ({layer}) — {why}")
        for label, attribute in (
            ("Owns", "what_it_owns"),
            ("Callers", "upstream_callers"),
            ("Targets", "downstream_targets"),
            ("Env", "env_vars"),
            ("Risks", "key_risks"),
        ):
            value = getattr(step, attribute, ())
            if isinstance(value, str):
                rendered = _md(value) if value else ""
            else:
                rendered = ", ".join(_md(item) for item in (value or ()))
            if rendered:
                lines.append(f"  - **{label}:** {rendered}")
        prompt = _md(getattr(step, "check_understanding_prompt", ""))
        if prompt:
            lines.append(f"  - **Check:** {prompt}")
        lines.append("")
    return "\n".join(lines).rstrip()


def _questions_section(brief: object) -> str:
    questions = tuple(getattr(brief, "questions", ()) or ())
    if not questions:
        return "## Interview questions\n\n_No study questions were generated._"
    parts = ["## Interview questions"]
    for index, question in enumerate(questions, start=1):
        topic = _md(getattr(question, "topic", "architecture"))
        difficulty = _md(getattr(question, "difficulty", "core"))
        source = _md(getattr(question, "source", "deterministic"))
        refs = [
            _code(item)
            for item in (
                *tuple(getattr(question, "grounded_files", ()) or ()),
                *tuple(getattr(question, "grounded_routes", ()) or ()),
            )
        ]
        lines = [
            f"### Q{index} — {_md(getattr(question, 'question', ''))}",
            "",
            f"**Topic:** {topic} · **Difficulty:** {difficulty} · **Source:** {source}",
        ]
        if refs:
            lines.append("")
            lines.append("**References:** " + ", ".join(refs))
        lines.extend(
            [
                "",
                "<details>",
                "<summary>Show answer</summary>",
                "",
                f"**What it tests:** {_md(getattr(question, 'what_it_tests', ''))}",
                "",
                f"**Model answer:** {_md(getattr(question, 'model_answer', ''))}",
            ]
        )
        gap = _md(getattr(question, "honest_gap_note", ""))
        if gap:
            lines.extend(["", f"**Honest gap note:** {gap}"])
        follow_up = _md(getattr(question, "follow_up", ""))
        if follow_up:
            lines.extend(["", f"**Follow-up:** {follow_up}"])
        lines.extend(["", "</details>"])
        parts.append("\n".join(lines))
    return "\n\n".join(parts)


def _posture_section(brief: object) -> str:
    posture = getattr(brief, "posture", None)
    readiness = getattr(posture, "deploy_readiness", None)
    lines = ["## Production posture", ""]
    lines.append(f"**Readiness:** {_md(getattr(readiness, 'label', 'unknown'))}")
    reasons = tuple(getattr(readiness, "reasons", ()) or ())
    if reasons:
        lines.extend(f"- {_md(reason)}" for reason in reasons)
    scorecards = tuple(getattr(posture, "lens_scorecards", ()) or ())
    if scorecards:
        lines.extend(
            [
                "",
                "| lens | status | score | findings | top rules |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for card in scorecards:
            rules = ", ".join(_md(item) for item in (getattr(card, "top_rules", ()) or ()))
            lines.append(
                f"| {_md(getattr(card, 'lens', ''))} | {_md(getattr(card, 'status', ''))} "
                f"| {_md(getattr(card, 'score', 0))} | {_md(getattr(card, 'finding_count', 0))} "
                f"| {rules or '—'} |"
            )
    else:
        lines.extend(["", "_No lens scorecards were available._"])
    lines.extend(
        [
            "",
            "### Strengths",
            "",
            _bullets(getattr(posture, "strengths", ()), "No strengths were identified."),
            "",
            "### Honest gaps",
            "",
            _bullets(getattr(posture, "gaps", ()), "No gaps were recorded."),
            "",
            "### Next steps",
            "",
            _bullets(getattr(posture, "next_steps", ()), "No next steps were recorded."),
        ]
    )
    return "\n".join(lines)


def _ai_section(brief: object) -> str:
    sections = getattr(brief, "ai_sections", {}) or {}
    if not sections:
        return ""
    parts = ["## AI-generated sections", "", "_AI-generated — validate before relying on it._"]
    for key in sorted(sections):
        parts.extend(["", f"### AI {_md(str(key).replace('_', ' '))}", "", _md(sections[key])])
    return "\n".join(parts)


def render_brief_markdown(brief: object) -> str:
    """Render a BriefReport 2.2 as a deterministic portable Markdown guide."""
    target = _md(getattr(brief, "target", "") or "project")
    mode = _md(getattr(brief, "mode", "overview"))
    schema = _md(getattr(brief, "schema_version", "2.2"))
    ai_state = _md(getattr(getattr(brief, "ai_status", None), "state", "disabled"))
    incomplete = "true" if bool(getattr(brief, "incomplete", False)) else "false"
    sections = [
        f"# VibeCheck Brief — {target}",
        f"schema {schema} · mode {mode} · AI {ai_state} · incomplete {incomplete}",
        _overview_section(brief),
        _architecture_section(brief),
        _flows_section(brief),
        _tour_section(brief),
        _questions_section(brief),
        _posture_section(brief),
        _ai_section(brief),
    ]
    warnings = tuple(getattr(brief, "warnings", ()) or ())
    if warnings:
        sections.append("## Warnings\n\n" + "\n".join(f"- {_md(item)}" for item in warnings))
    return "\n\n".join(section for section in sections if section).rstrip() + "\n"


__all__ = ["render_brief_markdown"]
