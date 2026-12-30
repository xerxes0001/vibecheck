"""MCP envelopes, scorecards, and result budgets."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from vibecheck.mcp_tools.schemas import _MAP_RESPONSE_BUDGET
from vibecheck.mcp_tools.validation import _ERROR_LIMIT
from vibecheck.models import ScanReport, Severity, VerifyReport, VerifyStatus
from vibecheck.redaction import redact_text

_METRICS_LIST_LIMITS: dict[str, int] = {
    "warnings": 10,
    "cycles": 5,
    "orphan_node_ids": 20,
    "fan_in_hotspots": 10,
    "fan_out_hotspots": 10,
}

_SEVERITY_RANK = {
    Severity.FIX_NOW: 3,
    Severity.FIX_SOON: 2,
    Severity.MINOR: 1,
}
_SEVERITY_THRESHOLD = {
    severity.value: rank for severity, rank in _SEVERITY_RANK.items()
}
_FAIL_ON_VALUES = ("fix_now", "fix_soon", "minor", "none")


def _severity_name(value: object) -> str:
    if isinstance(value, Severity):
        return value.value
    return str(value)



def _scan_exit_code(report: ScanReport, fail_on: str) -> int:
    if fail_on == "none":
        return 0
    threshold = _SEVERITY_RANK[Severity(fail_on)]
    for finding in report.findings:
        if _SEVERITY_RANK.get(finding.severity, 0) >= threshold:
            return 1
    return 0


def _verify_exit_code(report: VerifyReport, fail_on: str) -> int:
    if report.scorecard.triggered:
        return 1
    if fail_on == "none":
        return 0
    threshold = _SEVERITY_RANK[Severity(fail_on)]
    for item in report.findings:
        if item.status is VerifyStatus.FIXED:
            continue
        if _SEVERITY_RANK.get(item.finding.severity, 0) >= threshold:
            return 1
    return 0


def _redact_structured(value: object) -> Any:
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, Mapping):
        return {str(key): _redact_structured(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact_structured(item) for item in value]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return redact_text(str(value))


def _success_envelope(structured: dict[str, Any]) -> dict[str, Any]:
    payload = _redact_structured(structured)
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return {
        "content": [{"type": "text", "text": canonical}],
        "structuredContent": payload,
        "isError": False,
    }


def _error_envelope(message: object) -> dict[str, Any]:
    cleaned = redact_text(str(message))[:_ERROR_LIMIT]
    if not cleaned:
        cleaned = "VibeCheck tool failed"
    return {
        "content": [{"type": "text", "text": cleaned}],
        "isError": True,
    }



def _apply_finding_window(
    findings: Sequence[Any],
    *,
    severity_of: Callable[[Any], object],
    limit: int,
    offset: int,
    min_severity: str | None,
    summary_only: bool,
) -> tuple[list[Any], dict[str, Any]]:
    total = len(findings)
    threshold = _SEVERITY_THRESHOLD.get(min_severity) if min_severity else None
    matching = [
        finding
        for finding in findings
        if threshold is None
        or _SEVERITY_THRESHOLD.get(_severity_name(severity_of(finding)), 0) >= threshold
    ]
    omitted = total - len(matching)
    if summary_only:
        page: list[Any] = []
        has_more = bool(matching)
    else:
        page = matching[offset : offset + limit]
        has_more = offset + len(page) < len(matching)
    return page, {
        "total_findings": total,
        "returned_findings": len(page),
        "truncated": has_more,
        "next_offset": offset + len(page) if has_more and not summary_only else None,
        "omitted_by_severity": omitted,
    }


def _serialized_size(payload: object) -> int:
    return len(
        json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
    )


def _trim_metrics_lists(payload: dict[str, Any], *, budget: int) -> bool:
    metrics = payload.get("metrics")
    if not isinstance(metrics, dict):
        return _serialized_size(payload) <= budget
    for key, limit in _METRICS_LIST_LIMITS.items():
        items = metrics.get(key)
        if isinstance(items, list) and len(items) > limit:
            del items[limit:]
    if _serialized_size(payload) <= budget:
        return True
    for key in _METRICS_LIST_LIMITS:
        items = metrics.get(key)
        if not isinstance(items, list):
            continue
        while items and _serialized_size(payload) > budget:
            items.pop()
        if _serialized_size(payload) <= budget:
            return True
    return _serialized_size(payload) <= budget


def _trim_list_to_budget(
    payload: dict[str, Any], key: str, *, budget: int
) -> bool:
    items = payload.get(key)
    if not isinstance(items, list):
        return _serialized_size(payload) <= budget
    while items and _serialized_size(payload) > budget:
        items.pop()
    return _serialized_size(payload) <= budget


def _trim_map_nodes(payload: dict[str, Any], *, budget: int) -> bool:
    nodes = payload.get("nodes")
    if not isinstance(nodes, list):
        return _serialized_size(payload) <= budget
    truncation = payload.get("truncation")
    if not isinstance(truncation, dict):
        truncation = {}
        payload["truncation"] = truncation
    total = truncation.get("total")
    while nodes and _serialized_size(payload) > budget:
        nodes.pop()
        truncation["shown"] = len(nodes)
        if isinstance(total, int):
            truncation["omitted_nodes"] = max(0, total - len(nodes))
    remaining = {
        node.get("id") for node in nodes if isinstance(node, dict)
    }
    edges = payload.get("edges")
    if isinstance(edges, list):
        payload["edges"] = [
            edge
            for edge in edges
            if edge.get("source") in remaining
            and edge.get("target") in remaining
        ]
    return _serialized_size(payload) <= budget


def _trim_map_payload(
    payload: dict[str, Any], *, budget: int = _MAP_RESPONSE_BUDGET
) -> dict[str, Any]:
    if _serialized_size(payload) <= budget:
        return payload
    payload["truncated"] = True
    for key in ("findings", "flows", "edges", "clusters"):
        items = payload.get(key)
        if isinstance(items, list) and items:
            payload[key] = []
            if _serialized_size(payload) <= budget:
                return payload
    if _trim_metrics_lists(payload, budget=budget):
        return payload
    if _trim_list_to_budget(payload, "reading_order", budget=budget):
        return payload
    if _trim_list_to_budget(payload, "lens_scorecards", budget=budget):
        return payload
    if _trim_map_nodes(payload, budget=budget):
        return payload
    for key in (
        "reading_order",
        "lens_scorecards",
        "clusters",
        "flows",
        "findings",
        "edges",
    ):
        if isinstance(payload.get(key), list) and payload[key]:
            payload[key] = []
            if _serialized_size(payload) <= budget:
                return payload
    metrics = payload.get("metrics")
    if isinstance(metrics, dict):
        for key in _METRICS_LIST_LIMITS:
            if isinstance(metrics.get(key), list) and metrics[key]:
                metrics[key] = []
        if _serialized_size(payload) <= budget:
            return payload
    for key in ("target", "generated_at", "detail"):
        value = payload.get(key)
        if isinstance(value, str):
            while value and _serialized_size(payload) > budget:
                value = value[: len(value) // 2]
                payload[key] = value
        if _serialized_size(payload) <= budget:
            return payload
    return payload
