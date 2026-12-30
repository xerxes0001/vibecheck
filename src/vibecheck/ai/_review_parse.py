"""Response parsing for optional AI review."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping

from vibecheck.ai.client import AIClientError
from vibecheck.ai.settings import AISettings
from vibecheck.models import FindingCategory
from vibecheck.redaction import mask_secret, redact_text

_MAX_CANDIDATES = 20
_MAX_TEXT = 1000
_MAX_RESPONSE_CHARS = 1_000_000
_REASON_LIMIT = 300
_FENCED_JSON_BLOCK = re.compile(
    r"```(?:json)?[ \t]*\r?\n(.*?)\r?\n?```",
    re.DOTALL | re.IGNORECASE,
)
_FINDINGS_OBJECT = re.compile(r'\{\s*"findings"\s*:')
_CANDIDATE_KEYS = frozenset(
    {
        "slug",
        "rule",
        "category",
        "title",
        "severity",
        "confidence",
        "file",
        "line",
        "end_line",
        "snippet",
        "explanation",
        "plain_explanation",
        "impact",
        "what_could_happen",
        "remediation",
        "fix_prompt",
    }
)
_CATEGORY_VALUES = {item.value: item for item in FindingCategory}


def _redact_reason(
    reason: object,
    settings: AISettings | None,
    *,
    limit: int | None = _REASON_LIMIT,
) -> str:
    text = str(reason)
    if settings is not None and settings.api_key:
        text = text.replace(settings.api_key, mask_secret(settings.api_key))
    cleaned = redact_text(text).strip() or "AI review failed"
    return cleaned if limit is None else cleaned[:limit]


def _bounded_text(value: object, fallback: str) -> str:
    if not isinstance(value, str):
        return fallback
    cleaned = value.strip()
    return cleaned[:_MAX_TEXT] if cleaned else fallback


def _validate_candidates(payload: object) -> list[object]:
    if not isinstance(payload, Mapping) or set(payload) != {"findings"}:
        raise AIClientError("AI response must contain only a findings array")
    findings = payload.get("findings")
    if not isinstance(findings, list):
        raise AIClientError("AI response findings must be an array")
    if len(findings) > _MAX_CANDIDATES:
        raise AIClientError("AI response contains too many candidates")
    return findings


def _extract_candidates(response: str) -> list[object]:
    text = response.strip()
    if not text:
        raise AIClientError("AI response was empty")
    if len(text) > _MAX_RESPONSE_CHARS:
        raise AIClientError("AI response is too large")

    fenced_errors: list[str] = []
    full_errors: list[str] = []
    validation_error: str | None = None
    for match in _FENCED_JSON_BLOCK.finditer(text):
        try:
            payload = json.loads(match.group(1).strip())
        except json.JSONDecodeError as error:
            fenced_errors.append(error.msg)
            continue
        try:
            return _validate_candidates(payload)
        except AIClientError as error:
            validation_error = str(error)

    try:
        return _validate_candidates(json.loads(text))
    except json.JSONDecodeError as error:
        full_errors.append(error.msg)
    except AIClientError as error:
        validation_error = str(error)

    findings_start = _FINDINGS_OBJECT.search(text)
    if findings_start is not None:
        try:
            payload, _end = json.JSONDecoder().raw_decode(text, findings_start.start())
        except json.JSONDecodeError as error:
            full_errors.append(error.msg)
        else:
            return _validate_candidates(payload)

    if validation_error is not None:
        raise AIClientError(validation_error)
    error_message = (full_errors or fenced_errors or ["invalid JSON"])[-1]
    raise AIClientError(f"AI response is not valid JSON: {error_message}")




extract_review_payload = _extract_candidates
