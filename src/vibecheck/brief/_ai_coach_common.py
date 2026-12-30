"""Shared bounds and redaction helpers for grounded AI coaching."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from typing import Final

from vibecheck._payload_bounds import (
    PACKET_LIST_LIMITS,
    cap_payload_lists,
    shrink_payload_lists,
    truncate_payload_strings,
)
from vibecheck.ai.settings import API_KEY_ENV
from vibecheck.brief.models import MAX_EXCLUDED_REFS, MAX_QUESTIONS, BriefMode
from vibecheck.redaction import mask_secret, redact_text

DEFAULT_AI_PACKET_MAX_CHARS: Final[int] = 24_000
MAX_AI_MAX_FILES: Final[int] = 30
MAX_EXCERPT_LINES: Final[int] = 40
MAX_EXCERPT_CHARS: Final[int] = 1_200
MAX_PACKET_RUNS: Final[int] = 8
MAX_PACKET_NODES: Final[int] = 40
MAX_PACKET_QUESTIONS: Final[int] = 12
MAX_SECTION_CHARS: Final[int] = 4_000
MAX_ANSWER_CHARS: Final[int] = 2_000

_BACKTICK_RUN = re.compile(r"`+")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _coerce_mode(mode: BriefMode | str) -> BriefMode:
    if isinstance(mode, BriefMode):
        return mode
    try:
        return BriefMode(mode)
    except (TypeError, ValueError):
        raise ValueError(f"unsupported brief mode: {mode!r}") from None


def _validate_max_files(max_files: int) -> int:
    if (
        isinstance(max_files, bool)
        or not isinstance(max_files, int)
        or not 1 <= max_files <= MAX_AI_MAX_FILES
    ):
        raise ValueError(f"max_files must be an integer from 1 to {MAX_AI_MAX_FILES}")
    return max_files


def _validate_max_questions(max_questions: int) -> int:
    if (
        isinstance(max_questions, bool)
        or not isinstance(max_questions, int)
        or not 1 <= max_questions <= MAX_QUESTIONS
    ):
        raise ValueError(
            f"max_questions must be an integer from 1 to {MAX_QUESTIONS}"
        )
    return max_questions


def _enum_value(value: object) -> object:
    return getattr(value, "value", value)


def _safe_inline(value: object, *, limit: int = 500) -> str:
    text = _CONTROL.sub("", redact_text(str(value)))
    return " ".join(text.split())[:limit]


def _bounded_string_items(
    values: object,
    *,
    limit: int,
    item_chars: int = 300,
) -> list[str]:
    cleaned: list[str] = []
    seen: set[str] = set()
    for value in values if isinstance(values, (list, tuple)) else ():
        item = _safe_inline(value, limit=item_chars)
        if not item or item in seen:
            continue
        seen.add(item)
        cleaned.append(item)
        if len(cleaned) >= limit:
            break
    return cleaned


def _fence_for(text: str) -> str:
    longest = max(
        (len(match.group(0)) for match in _BACKTICK_RUN.finditer(text)),
        default=0,
    )
    return "`" * max(5, longest + 2)


def _serialized_size(value: object) -> int:
    return len(
        json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        )
    )


def _bound_payload(payload: dict[str, object]) -> dict[str, object]:
    file_items = payload.get("files")
    if isinstance(file_items, list):
        while file_items and _serialized_size(payload) > DEFAULT_AI_PACKET_MAX_CHARS:
            last = file_items[-1]
            if isinstance(last, dict) and last.get("excerpt"):
                last["excerpt"] = ""
                last["token_estimate"] = 0
            else:
                file_items.pop()
    cap_payload_lists(payload, limits=PACKET_LIST_LIMITS, default_limit=20)
    shrink_payload_lists(
        payload,
        budget=DEFAULT_AI_PACKET_MAX_CHARS,
        size_func=_serialized_size,
    )
    for string_limit in (600, 200, 64, 16, 0):
        if _serialized_size(payload) <= DEFAULT_AI_PACKET_MAX_CHARS:
            break
        truncated = truncate_payload_strings(payload, limit=string_limit)
        if isinstance(truncated, dict):
            payload = truncated
    return payload


def _bounded_response_text(value: object, *, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    return redact_text(value.strip())[:limit]


def _clean_excluded(values: list[str]) -> tuple[str, ...]:
    cleaned = {
        _safe_inline(value, limit=500)
        for value in values
        if isinstance(value, str) and value.strip()
    }
    return tuple(sorted(cleaned))[:MAX_EXCLUDED_REFS]


def _sanitize_reason(error: BaseException, env: Mapping[str, str]) -> str:
    text = str(error)
    api_key = env.get(API_KEY_ENV, "").strip()
    if api_key:
        text = text.replace(api_key, mask_secret(api_key))
    return _safe_inline(text or error.__class__.__name__, limit=500)


def _environment(env: Mapping[str, str] | None) -> Mapping[str, str]:
    return os.environ if env is None else env
