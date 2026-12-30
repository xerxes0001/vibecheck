"""MCP ``vibecheck_brief`` handler and response budget trimmer."""

from __future__ import annotations

import os
from collections.abc import Mapping
from typing import Any

from vibecheck.mcp_tools._brief_trim import (
    _BRIEF_RESPONSE_BUDGET,
    _trim_brief_payload,
)
from vibecheck.mcp_tools.service import _config_root, _load_service_config
from vibecheck.mcp_tools.validation import (
    ServiceUnavailableError,
    ToolArgumentError,
    _require_existing_path,
)
from vibecheck.models import model_to_dict
from vibecheck.redaction import redact_payload

_AI_ENV_VARS = (
    "VIBECHECK_AI_BASE_URL",
    "VIBECHECK_AI_API_KEY",
    "VIBECHECK_AI_MODEL",
)
_AI_ENRICHMENT_FAILURES = (KeyError, OSError, RuntimeError, TypeError, ValueError)

BRIEF_TOOL_SPEC: dict[str, Any] = {
    "name": "vibecheck_brief",
    "description": (
        "Build a redacted, offline-first engineering study brief with flows, "
        "a reading tour, interview questions, and production posture."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "path": {"type": "string", "minLength": 1},
            "mode": {
                "type": "string",
                "enum": ["overview", "interview", "review"],
                "default": "overview",
            },
            "offline": {"type": "boolean", "default": True},
            "max_questions": {
                "type": "integer",
                "minimum": 1,
                "maximum": 30,
                "default": 10,
            },
            "lens": {
                "type": ["string", "null"],
                "enum": [None, "reliability", "boundaries", "architecture", "ops", "all"],
                "default": None,
            },
        },
        "required": ["path"],
        "additionalProperties": False,
    },
}


def _parse_lens(value: object) -> tuple[str, ...]:
    if value is None:
        return ("all",)
    try:
        from vibecheck.lenses import parse_lens_selection
    except ImportError as error:
        raise ServiceUnavailableError("lens support is not available") from error
    try:
        return tuple(parse_lens_selection((str(value),)))
    except ValueError as error:
        raise ToolArgumentError(f"invalid lens selection: {error}") from error


def _collect_inputs(
    target: object,
    *,
    config: object,
    lens_selection: tuple[str, ...],
) -> object:
    try:
        from vibecheck.brief.engine import collect_brief_inputs
    except ImportError as error:
        raise ServiceUnavailableError("brief engine is not available") from error
    return collect_brief_inputs(
        target,  # type: ignore[arg-type]
        config=config,  # type: ignore[arg-type]
        lens_selection=lens_selection,
    )


def _build_report(
    inputs: object,
    *,
    mode: str,
    max_questions: int,
) -> object:
    try:
        from vibecheck.brief.engine import build_brief
    except ImportError as error:
        raise ServiceUnavailableError("brief engine is not available") from error
    return build_brief(
        inputs.graph,
        inputs.scan_report,
        inputs.lens_run,
        mode=mode,
        max_questions=max_questions,
    )


def _enrich_report(
    report: object,
    *,
    inputs: object,
    config: object,
    mode: str,
    max_questions: int,
) -> object:
    try:
        from vibecheck.brief.ai_coach import enrich_brief_with_ai
    except ImportError:
        return report
    try:
        return enrich_brief_with_ai(
            report,  # type: ignore[arg-type]
            graph=inputs.graph,
            files=inputs.files,
            config=config,  # type: ignore[arg-type]
            mode=mode,
            max_questions=max_questions,
        )
    except _AI_ENRICHMENT_FAILURES as error:
        try:
            from dataclasses import replace

            from vibecheck.brief.models import AIBriefStatus
            from vibecheck.models import AIState
            from vibecheck.redaction import redact_text
        except ImportError:
            return report
        status = AIBriefStatus(
            requested=True,
            state=AIState.FAILED,
            reason=redact_text(f"AI enrichment failed: {error}")[:400],
        )
        return replace(report, ai_status=status, ai_enriched=False)  # type: ignore[type-var]


def _brief_payload(report: object) -> dict[str, Any]:
    payload: Any = None
    try:
        from vibecheck.brief.models import brief_to_dict
    except ImportError:
        brief_to_dict = None
    if brief_to_dict is not None:
        try:
            payload = brief_to_dict(report)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            payload = None
    if payload is None:
        payload = model_to_dict(report)
    redacted = redact_payload(payload)
    if not isinstance(redacted, dict):
        raise TypeError("brief payload serialization failed")
    return redacted


def _ai_configured() -> bool:
    return all(os.environ.get(name, "").strip() for name in _AI_ENV_VARS)


def _tool_brief(arguments: Mapping[str, Any]) -> dict[str, Any]:
    target = _require_existing_path(arguments["path"])
    mode = str(arguments["mode"])
    offline = bool(arguments["offline"])
    max_questions = int(arguments["max_questions"])
    selected_lenses = _parse_lens(arguments.get("lens"))
    config = _load_service_config(_config_root(target), offline=offline)
    inputs = _collect_inputs(
        target,
        config=config,
        lens_selection=selected_lenses,
    )
    report = _build_report(
        inputs,
        mode=mode,
        max_questions=max_questions,
    )
    if not offline and _ai_configured():
        report = _enrich_report(
            report,
            inputs=inputs,
            config=config,
            mode=mode,
            max_questions=max_questions,
        )
    payload = _brief_payload(report)
    return _trim_brief_payload(payload, budget=_BRIEF_RESPONSE_BUDGET)


TOOL_SPECS = (BRIEF_TOOL_SPEC,)
HANDLERS = {"vibecheck_brief": _tool_brief}


__all__ = [
    "BRIEF_TOOL_SPEC",
    "HANDLERS",
    "TOOL_SPECS",
    "_trim_brief_payload",
]
