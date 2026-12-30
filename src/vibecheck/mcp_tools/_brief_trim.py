"""Deterministic response-budget trimming for ``vibecheck_brief``."""

from __future__ import annotations

import copy
from typing import Any

from vibecheck._payload_bounds import (
    cap_payload_lists,
    shrink_payload_lists,
    truncate_payload_strings,
)
from vibecheck.mcp_tools.envelopes import _serialized_size

_BRIEF_RESPONSE_BUDGET = 32_000

_TEXT_LIMITS_STAGE_ONE = {
    "model_answer": 1_000,
    "what_it_tests": 500,
    "question": 1_000,
}
_TEXT_LIMITS_STAGE_TWO = {
    "question": 300,
    "what_it_tests": 300,
    "model_answer": 300,
    "honest_gap_note": 300,
    "follow_up": 300,
}
_BRIEF_LIST_LIMITS = {
    "stack": 20,
    "layer_inventory": 20,
    "entrypoints": 20,
    "external_services": 20,
    "env_contract_summary": 20,
    "flows": 8,
    "reading_tour": 8,
    "questions": 30,
    "steps": 8,
    "env_vars": 20,
    "risks": 10,
    "upstream_callers": 20,
    "downstream_targets": 20,
    "key_risks": 10,
    "reasons": 10,
    "lens_scorecards": 4,
    "strengths": 10,
    "gaps": 10,
    "next_steps": 10,
    "grounded_files": 20,
    "grounded_routes": 20,
    "excluded_symbols": 50,
    "excluded_routes": 50,
    "warnings": 25,
    "top_rules": 10,
}
_PROTECTED_SCHEMA_STRINGS = {
    "schema_version",
    "generated_at",
    "mode",
    "state",
    "status",
    "layer",
    "risk",
    "topic",
    "difficulty",
    "source",
    "auth_status",
    "id",
}


def _trim_string_list(items: object, limit: int) -> None:
    if isinstance(items, list):
        for index, item in enumerate(items):
            if isinstance(item, str) and len(item) > limit:
                items[index] = item[:limit]


def _truncate_stage_one(payload: dict[str, Any]) -> None:
    for question in payload.get("questions", []):
        if not isinstance(question, dict):
            continue
        for key, limit in _TEXT_LIMITS_STAGE_ONE.items():
            value = question.get(key)
            if isinstance(value, str) and len(value) > limit:
                question[key] = value[:limit]
    overview = payload.get("overview")
    if isinstance(overview, dict):
        for key, value in list(overview.items()):
            if isinstance(value, str) and len(value) > 2_000:
                overview[key] = value[:2_000]
            elif isinstance(value, list):
                _trim_string_list(value, 2_000)
    mermaid = payload.get("mermaid")
    if isinstance(mermaid, str) and len(mermaid) > 8_000:
        payload["mermaid"] = mermaid[:8_000]


def _truncate_stage_two(payload: dict[str, Any]) -> None:
    for question in payload.get("questions", []):
        if not isinstance(question, dict):
            continue
        for key, limit in _TEXT_LIMITS_STAGE_TWO.items():
            value = question.get(key)
            if isinstance(value, str) and len(value) > limit:
                question[key] = value[:limit]


def _add_trim_warning(payload: dict[str, Any]) -> None:
    payload["incomplete"] = True
    warning = "The brief response was trimmed to fit the 32,000-character MCP budget."
    warnings = payload.get("warnings")
    if not isinstance(warnings, list):
        warnings = []
        payload["warnings"] = warnings
    if warning in warnings:
        return
    while len(warnings) >= 25:
        warnings.pop()
    warnings.insert(0, warning)


def _keep_trailing(items: object, keep: int) -> list[Any]:
    if not isinstance(items, list):
        return []
    return items[:keep]


def _trim_brief_payload(
    payload: dict[str, Any],
    *,
    budget: int = _BRIEF_RESPONSE_BUDGET,
) -> dict[str, Any]:
    """Trim a canonical BriefReport payload deterministically into budget."""
    trimmed = copy.deepcopy(payload)
    if _serialized_size(trimmed) <= budget:
        return trimmed
    _add_trim_warning(trimmed)
    cap_payload_lists(
        trimmed,
        limits=_BRIEF_LIST_LIMITS,
        default_limit=50,
    )
    if _serialized_size(trimmed) <= budget:
        return trimmed

    trimmed["ai_sections"] = {}
    if _serialized_size(trimmed) <= budget:
        return trimmed

    for key in ("questions", "reading_tour", "flows"):
        items = trimmed.get(key)
        if isinstance(items, list) and len(items) > 1:
            while len(items) > 1 and _serialized_size(trimmed) > budget:
                items.pop()
            if _serialized_size(trimmed) <= budget:
                return trimmed

    for key in ("excluded_symbols", "excluded_routes"):
        trimmed[key] = []
    if _serialized_size(trimmed) <= budget:
        return trimmed

    _truncate_stage_one(trimmed)
    if _serialized_size(trimmed) <= budget:
        return trimmed

    trimmed["mermaid"] = ""
    warnings = trimmed.get("warnings")
    if isinstance(warnings, list) and len(warnings) > 10:
        del warnings[10:]
    if _serialized_size(trimmed) <= budget:
        return trimmed

    posture = trimmed.get("posture")
    if isinstance(posture, dict):
        scorecards = posture.get("lens_scorecards")
        if isinstance(scorecards, list):
            posture["lens_scorecards"] = _keep_trailing(scorecards, 1)
    if _serialized_size(trimmed) <= budget:
        return trimmed

    for key in ("flows", "reading_tour"):
        trimmed[key] = _keep_trailing(trimmed.get(key), 1)
    if _serialized_size(trimmed) <= budget:
        return trimmed

    trimmed["questions"] = _keep_trailing(trimmed.get("questions"), 1)
    _truncate_stage_two(trimmed)
    if _serialized_size(trimmed) <= budget:
        return trimmed

    post_trim = trimmed.get("posture")
    if isinstance(post_trim, dict):
        for key in ("strengths", "gaps", "next_steps"):
            post_trim[key] = _keep_trailing(post_trim.get(key), 1)
        readiness = post_trim.get("deploy_readiness")
        if isinstance(readiness, dict):
            readiness["reasons"] = _keep_trailing(readiness.get("reasons"), 1)
    _trim_string_list(trimmed.get("warnings"), 300)
    if isinstance(trimmed.get("ai_sections"), dict):
        for key, value in list(trimmed["ai_sections"].items()):
            if isinstance(value, str):
                trimmed["ai_sections"][key] = value[:300]
    shrink_payload_lists(
        trimmed,
        budget=budget,
        size_func=_serialized_size,
    )
    for string_limit in (600, 200, 64, 32):
        if _serialized_size(trimmed) <= budget:
            break
        truncated = truncate_payload_strings(
            trimmed,
            limit=string_limit,
            protected=frozenset(_PROTECTED_SCHEMA_STRINGS),
        )
        if isinstance(truncated, dict):
            trimmed = truncated
    if _serialized_size(trimmed) > budget:
        raise RuntimeError("brief payload could not be trimmed within the MCP budget")
    return trimmed


__all__ = ["_BRIEF_RESPONSE_BUDGET", "_trim_brief_payload"]
