"""Deterministic list and string bounds for serialized payloads."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

MAX_PACKET_ENV_READS = 20
MAX_PACKET_EXPORTS = 20
MAX_PACKET_REFS = 20
MAX_PACKET_ROUTES = 32
PACKET_LIST_LIMITS = {
    "allowed_files": 30,
    "allowed_routes": MAX_PACKET_ROUTES,
    "files": 30,
    "nodes": 40,
    "routes": MAX_PACKET_ROUTES,
    "flows": 8,
    "questions": 12,
    "reading_tour": 8,
    "stack": 12,
    "layer_inventory": 12,
    "entrypoints": 12,
    "external_services": 20,
    "env_contract_summary": 20,
    "steps": 8,
    "risks": 5,
    "key_risks": 5,
    "exports": MAX_PACKET_EXPORTS,
    "env_reads": MAX_PACKET_ENV_READS,
    "grounded_files": MAX_PACKET_REFS,
    "grounded_routes": MAX_PACKET_REFS,
}
_LIST_PATH_PRIORITIES = {
    ("files",): 0,
    ("graph", "nodes"): 10,
    ("graph", "flows"): 20,
    ("brief", "questions"): 30,
    ("brief", "reading_tour"): 40,
    ("brief", "flows"): 50,
    ("allowed_routes",): 60,
    ("graph", "routes"): 70,
}


def cap_payload_lists(
    value: object,
    *,
    limits: Mapping[str, int],
    default_limit: int = 20,
) -> None:
    """Cap and deduplicate string lists in place."""
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(item, list):
                if item and all(isinstance(entry, str) for entry in item):
                    item[:] = list(dict.fromkeys(item))
                item[:] = item[: limits.get(str(key), default_limit)]
            cap_payload_lists(item, limits=limits, default_limit=default_limit)
    elif isinstance(value, list):
        for item in value:
            cap_payload_lists(item, limits=limits, default_limit=default_limit)


def _mutable_list_paths(
    value: object,
    path: tuple[str | int, ...] = (),
) -> list[tuple[tuple[str | int, ...], list[Any]]]:
    found: list[tuple[tuple[str | int, ...], list[Any]]] = []
    if isinstance(value, dict):
        for key in sorted(value):
            item = value[key]
            child_path = (*path, str(key))
            if isinstance(item, list):
                found.append((child_path, item))
            found.extend(_mutable_list_paths(item, child_path))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            found.extend(_mutable_list_paths(item, (*path, index)))
    return found


def _drop_from_list_path(
    payload: dict[str, Any],
    path: tuple[str | int, ...],
) -> None:
    current: object = payload
    for part in path:
        if isinstance(current, dict) and isinstance(part, str):
            current = current.get(part)
        elif isinstance(current, list) and isinstance(part, int):
            current = current[part]
        else:
            return
    if isinstance(current, list) and current:
        current.pop()


def shrink_payload_lists(
    payload: dict[str, Any],
    *,
    budget: int,
    size_func: Callable[[object], int],
) -> None:
    """Pop deterministic list tails until the serialized payload fits."""
    while size_func(payload) > budget:
        candidates = sorted(
            _mutable_list_paths(payload),
            key=lambda item: (
                _LIST_PATH_PRIORITIES.get(item[0], 100 + len(item[0])),
                item[0],
            ),
        )
        nonempty = [item for item in candidates if item[1]]
        if not nonempty:
            return
        _drop_from_list_path(payload, nonempty[0][0])


def truncate_payload_strings(
    value: object,
    *,
    limit: int,
    protected: frozenset[str] = frozenset(),
    key: str = "",
) -> object:
    """Truncate non-protected strings without removing the payload shape."""
    if isinstance(value, str):
        if key in protected:
            return value
        return value[:limit]
    if isinstance(value, list):
        return [
            truncate_payload_strings(
                item,
                limit=limit,
                protected=protected,
                key=key,
            )
            for item in value
        ]
    if isinstance(value, dict):
        return {
            str(item_key): truncate_payload_strings(
                item,
                limit=limit,
                protected=protected,
                key=str(item_key),
            )
            for item_key, item in value.items()
        }
    return value


__all__ = [
    "MAX_PACKET_ENV_READS",
    "MAX_PACKET_EXPORTS",
    "MAX_PACKET_REFS",
    "MAX_PACKET_ROUTES",
    "PACKET_LIST_LIMITS",
    "cap_payload_lists",
    "shrink_payload_lists",
    "truncate_payload_strings",
]
