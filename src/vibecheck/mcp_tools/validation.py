"""MCP tool argument validation and errors."""

from __future__ import annotations

import copy
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from vibecheck.mcp_tools.schemas import _DEFAULT_LIMIT, _MAX_LIMIT

_ERROR_LIMIT = 400


class UnknownToolError(LookupError):
    """Raised when a tool name is not part of the VibeCheck tool surface."""


class ToolArgumentError(ValueError):
    """A tool-level argument validation failure."""


class ServiceUnavailableError(RuntimeError):
    """A lazily imported Wave 2 service is not available in this build."""

def _type_matches(value: object, declared: object) -> bool:
    names = [declared] if isinstance(declared, str) else list(declared or [])
    for name in names:
        if name == "string" and isinstance(value, str):
            return True
        if name == "boolean" and isinstance(value, bool):
            return True
        if (
            name == "integer"
            and isinstance(value, int)
            and not isinstance(value, bool)
        ):
            return True
        if (
            name == "number"
            and isinstance(value, (int, float))
            and not isinstance(value, bool)
        ):
            return True
        if name == "object" and isinstance(value, Mapping):
            return True
        if name == "array" and isinstance(value, list):
            return True
        if name == "null" and value is None:
            return True
    return False


def _check_value(name: str, value: object, spec: Mapping[str, Any]) -> None:
    declared = spec.get("type")
    if declared is not None and not _type_matches(value, declared):
        raise ToolArgumentError(f"Invalid type for argument '{name}'")
    if value is None:
        return
    if "enum" in spec and value not in spec["enum"]:
        raise ToolArgumentError(f"Invalid value for argument '{name}'")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in spec and value < spec["minimum"]:
            raise ToolArgumentError(
                f"Argument '{name}' must be at least {spec['minimum']}"
            )
        if "maximum" in spec and value > spec["maximum"]:
            raise ToolArgumentError(
                f"Argument '{name}' must be at most {spec['maximum']}"
            )
    if isinstance(value, str) and len(value) < int(spec.get("minLength", 0)):
        raise ToolArgumentError(f"Argument '{name}' must not be empty")


def _validate_arguments(
    tool: Mapping[str, Any], arguments: object
) -> dict[str, Any]:
    if not isinstance(arguments, Mapping):
        raise ToolArgumentError("Tool arguments must be a JSON object")
    schema = tool["inputSchema"]
    properties = schema["properties"]

    unknown = sorted(str(key) for key in arguments if key not in properties)
    if unknown:
        raise ToolArgumentError(
            "Unexpected argument(s): " + ", ".join(unknown)
        )
    for required in schema.get("required", []):
        if required not in arguments:
            raise ToolArgumentError(f"Missing required argument: {required}")

    normalized: dict[str, Any] = {}
    for name, spec in properties.items():
        if name in arguments:
            value = arguments[name]
            _check_value(name, value, spec)
            normalized[name] = value
        elif "default" in spec:
            normalized[name] = copy.deepcopy(spec["default"])

    return normalized


def _validate_verify_source(arguments: Mapping[str, Any]) -> None:
    baseline = arguments.get("baseline_json")
    git_base = arguments.get("git_base")
    if baseline is None and git_base is None:
        raise ToolArgumentError(
            "Exactly one of baseline_json or git_base must be provided"
        )
    if baseline is not None and git_base is not None:
        raise ToolArgumentError(
            "Exactly one of baseline_json or git_base must be provided"
        )
    if baseline is not None:
        if not isinstance(baseline, str) or not baseline.strip():
            raise ToolArgumentError("baseline_json must be a non-empty JSON string")
        try:
            parsed = json.loads(baseline)
        except (json.JSONDecodeError, ValueError) as error:
            raise ToolArgumentError("baseline_json is not valid JSON") from error
        if not isinstance(parsed, (dict, list)):
            raise ToolArgumentError(
                "baseline_json must contain a JSON object or array"
            )
    elif not isinstance(git_base, str) or not git_base.strip():
        raise ToolArgumentError("git_base must be a non-empty string")


def _require_existing_path(value: str) -> Path:
    target = Path(value)
    if not target.exists():
        raise ToolArgumentError("path does not exist")
    return target



def _budget_arguments(arguments: Mapping[str, Any]) -> dict[str, Any]:
    limit = int(arguments.get("limit", _DEFAULT_LIMIT))
    offset = int(arguments.get("offset", 0))
    return {
        "limit": max(1, min(limit, _MAX_LIMIT)),
        "offset": max(0, offset),
        "min_severity": arguments.get("min_severity"),
        "summary_only": bool(arguments.get("summary_only", False)),
    }


