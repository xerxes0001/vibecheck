"""Recursive payload redaction and changed-key reporting."""

from __future__ import annotations

from collections.abc import Mapping

from vibecheck.redaction.patterns import (
    _CAMEL_BOUNDARY,
    _KEY_SEPARATORS,
    _SENSITIVE_JOINED,
    REDACTED,
    SAFE_KEY_NAMES,
    SENSITIVE_KEY_TOKENS,
)
from vibecheck.redaction.text import mask_secret, redact_text


def _key_tokens(key: str) -> tuple[list[str], str]:
    spaced = _CAMEL_BOUNDARY.sub("_", key)
    tokens = [token for token in _KEY_SEPARATORS.split(spaced.lower()) if token]
    return tokens, "".join(tokens)


def is_sensitive_key(key: str) -> bool:
    """True when a dictionary key's name suggests its value is a secret."""
    if not key:
        return False
    tokens, joined = _key_tokens(key)
    if joined in SAFE_KEY_NAMES:
        return False
    if any(token in SENSITIVE_KEY_TOKENS for token in tokens):
        return True
    return any(marker in joined for marker in _SENSITIVE_JOINED)


def _redact_with_paths(
    value: object, path: str, *, force_secret: bool = False
) -> tuple[object, list[str]]:
    changed: list[str] = []
    if isinstance(value, str):
        new_value = mask_secret(value) if force_secret else redact_text(value)
        if new_value != value and path:
            changed.append(path)
        return new_value, changed
    if isinstance(value, BaseException):
        text = str(value)
        new_value = mask_secret(text) if force_secret else redact_text(text)
        if new_value != text and path:
            changed.append(path)
        return new_value, changed
    if isinstance(value, Mapping):
        result: dict[object, object] = {}
        for key, item in value.items():
            key_text = str(key)
            child_path = f"{path}.{key_text}" if path else key_text
            secret_key = force_secret or is_sensitive_key(key_text)
            new_item, item_changes = _redact_with_paths(
                item, child_path, force_secret=secret_key
            )
            result[key] = new_item
            changed.extend(item_changes)
        return result, changed
    if isinstance(value, list):
        items: list[object] = []
        for index, item in enumerate(value):
            child_path = f"{path}.{index}" if path else str(index)
            new_item, item_changes = _redact_with_paths(
                item, child_path, force_secret=force_secret
            )
            items.append(new_item)
            changed.extend(item_changes)
        return items, changed
    if isinstance(value, tuple):
        tuple_items: list[object] = []
        for index, item in enumerate(value):
            child_path = f"{path}.{index}" if path else str(index)
            new_item, item_changes = _redact_with_paths(
                item, child_path, force_secret=force_secret
            )
            tuple_items.append(new_item)
            changed.extend(item_changes)
        return tuple(tuple_items), changed
    if value is None or isinstance(value, (bool, int, float)):
        if force_secret and value is not None:
            if path:
                changed.append(path)
            return REDACTED, changed
        return value, changed
    return value, changed


def redact_payload(value: object) -> object:
    """Recursively redact strings, sensitive mappings, and exception text."""
    cleaned, _ = _redact_with_paths(value, "")
    return cleaned


def redacted_keys(value: object) -> tuple[str, ...]:
    """Return sorted dotted paths whose values were changed by redaction."""
    _, changed = _redact_with_paths(value, "")
    return tuple(sorted(dict.fromkeys(changed)))
