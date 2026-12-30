"""Rendering, validation, and service seams for ``vibecheck brief``."""

from __future__ import annotations

from pathlib import Path

import click

from vibecheck.cli_scan import _emit_stdout
from vibecheck.cli_support import (
    _cli_boundary,
    _fail,
    _usage,
    _write_atomic,
)

_AI_ENRICHMENT_FAILURES = (KeyError, OSError, RuntimeError, TypeError, ValueError)


def _redacted_path(value: object) -> str:
    from vibecheck.redaction import redact_text

    return redact_text(str(value))


def _brief_temp_html_path(path: Path) -> Path:
    from vibecheck import cli as cli_module

    candidate = cli_module._temp_html_path(path)
    if candidate.name.startswith("vibecheck-") and not candidate.name.startswith(
        "vibecheck-brief-"
    ):
        renamed = candidate.with_name(
            "vibecheck-brief-" + candidate.name.removeprefix("vibecheck-")
        )
        return renamed
    return candidate


def _validate_flag_combinations(
    *,
    out_path: str | None,
    html_output: bool,
    markdown_path: str | None,
    json_path: str | None,
    ai: bool,
    ai_dry_run: bool,
    offline: bool,
    interactive: bool,
    max_questions: int,
    ai_max_files: int,
    is_tty: bool,
) -> None:
    if out_path is not None and html_output:
        _usage("use either --out or --html, not both")
    if out_path == "-":
        _usage("--out must be a file path")
    if json_path == "-" and markdown_path == "-":
        _usage("only one of --json or --markdown may write to stdout")
    if not 1 <= max_questions <= 30:
        _usage("--max-questions must be between 1 and 30")
    if not 1 <= ai_max_files <= 30:
        _usage("--ai-max-files must be between 1 and 30")
    if ai and offline and not ai_dry_run:
        _usage("--ai needs network access; use --ai-dry-run when running offline")
    if interactive:
        if not is_tty:
            _usage("--interactive requires an interactive terminal")
        if json_path == "-" or markdown_path == "-":
            _usage("--interactive cannot be combined with --json - or --markdown -")
        if ai_dry_run:
            _usage("--interactive cannot be combined with --ai-dry-run")


def _collect_inputs(
    path: Path,
    *,
    config: object,
    lens_selection: tuple[str, ...],
) -> object:
    try:
        from vibecheck.brief.engine import collect_brief_inputs
    except ImportError:
        _fail("brief engine is not available in this build")
    return _cli_boundary(
        lambda: collect_brief_inputs(
            path,
            config=config,  # type: ignore[arg-type]
            lens_selection=lens_selection,
        ),
        failure="brief failed",
    )


def _build_report(
    inputs: object,
    *,
    mode: str,
    max_questions: int,
) -> object:
    try:
        from vibecheck.brief.engine import build_brief
    except ImportError:
        _fail("brief engine is not available in this build")
    return _cli_boundary(
        lambda: build_brief(
            inputs.graph,
            inputs.scan_report,
            inputs.lens_run,
            mode=mode,
            max_questions=max_questions,
        ),
        failure="brief failed",
    )


def _enrich_report(
    report: object,
    *,
    inputs: object,
    config: object,
    mode: str,
    max_questions: int,
    max_files: int,
    dry_run: bool,
) -> object:
    try:
        from vibecheck.brief.ai_coach import enrich_brief_with_ai
    except ImportError:
        _fail("AI coach is not available in this build")
    try:
        return enrich_brief_with_ai(
            report,  # type: ignore[arg-type]
            graph=inputs.graph,
            files=inputs.files,
            config=config,  # type: ignore[arg-type]
            mode=mode,
            max_questions=max_questions,
            max_files=max_files,
            dry_run=dry_run,
        )
    except _AI_ENRICHMENT_FAILURES as error:
        return _failed_ai_report(report, dry_run=dry_run, error=error)


def _failed_ai_report(
    report: object,
    *,
    dry_run: bool,
    error: object,
) -> object:
    try:
        from dataclasses import replace

        from vibecheck.brief.models import AIBriefStatus
        from vibecheck.models import AIState
        from vibecheck.redaction import redact_text
    except ImportError:
        return report
    status = AIBriefStatus(
        requested=True,
        dry_run=dry_run,
        state=AIState.FAILED,
        reason=redact_text(f"AI enrichment failed: {error}")[:400],
    )
    return replace(report, ai_status=status, ai_enriched=False)  # type: ignore[type-var]


def _serialize_report(report: object) -> str:
    try:
        from vibecheck.brief.models import brief_to_json
    except ImportError:
        _fail("brief models are not available in this build")
    return _cli_boundary(
        lambda: brief_to_json(report),  # type: ignore[arg-type]
        failure="could not serialize brief",
    )


def _render_markdown(report: object) -> str:
    try:
        from vibecheck.export.brief_markdown import render_brief_markdown
    except ImportError:
        _fail("Markdown brief export is not available in this build")
    return _cli_boundary(
        lambda: render_brief_markdown(report),
        failure="could not render Markdown brief",
    )


def _render_html(report: object) -> str:
    try:
        from vibecheck.report.brief_html import render_brief_html
    except ImportError:
        _fail("HTML brief rendering is not available in this build")
    return _cli_boundary(
        lambda: render_brief_html(report),
        failure="could not render HTML brief",
    )


def _render_ai_dry_run(
    report: object,
    *,
    inputs: object,
    mode: str,
    max_files: int,
) -> str:
    try:
        from vibecheck.brief.ai_coach import (
            build_ai_coach_packet,
            render_ai_dry_run,
        )
    except ImportError:
        _fail("AI coach is not available in this build")
    return _cli_boundary(
        lambda: render_ai_dry_run(
            build_ai_coach_packet(
                report,  # type: ignore[arg-type]
                inputs.graph,
                inputs.files,
                mode=mode,
                max_files=max_files,
            )
        ),
        failure="could not render AI dry run",
    )


def _run_interactive(
    report: object,
    *,
    inputs: object,
    config: object,
    ai: bool,
    mode: str,
) -> None:
    try:
        from vibecheck.brief.interactive import run_drill
    except ImportError:
        _fail("interactive drill is not available in this build")
    coaching_func = None
    if ai:
        try:
            from vibecheck.brief.ai_coach import coach_answer
        except ImportError:
            _fail("AI coach is not available in this build")

        def coaching_func(question: object, answer: str) -> tuple[str, ...]:  # type: ignore[misc]
            return coach_answer(
                question,  # type: ignore[arg-type]
                answer,
                graph=inputs.graph,
                files=inputs.files,
                config=config,  # type: ignore[arg-type]
                mode=mode,
            )

    _cli_boundary(
        lambda: run_drill(
            report,  # type: ignore[arg-type]
            output_func=click.echo,
            coaching_func=coaching_func,
        ),
        failure="interactive drill failed",
    )


def _write_payload(destination: str | Path, text: str) -> None:
    if destination == "-":
        _emit_stdout(text)
        return
    _write_atomic(Path(destination), text)


def _render_brief_summary(report: object, *, to_stderr: bool) -> None:
    target = getattr(report, "target", "") or "project"
    mode = getattr(report, "mode", "overview")
    mode = getattr(mode, "value", mode)
    flows = len(getattr(report, "flows", ()) or ())
    tour = len(getattr(report, "reading_tour", ()) or ())
    questions = len(getattr(report, "questions", ()) or ())
    ai_status = getattr(report, "ai_status", None)
    ai_state = getattr(ai_status, "state", "disabled")
    ai_state = getattr(ai_state, "value", ai_state)
    click.echo(
        f"Brief: {_redacted_path(target)} ({mode}) · {flows} flows · "
        f"{tour} reading steps · {questions} questions",
        err=to_stderr,
    )
    click.echo(f"AI: {ai_state}", err=to_stderr)


__all__ = [
    "_brief_temp_html_path",
    "_build_report",
    "_collect_inputs",
    "_enrich_report",
    "_redacted_path",
    "_render_ai_dry_run",
    "_render_brief_summary",
    "_render_html",
    "_render_markdown",
    "_run_interactive",
    "_serialize_report",
    "_validate_flag_combinations",
    "_write_payload",
]
