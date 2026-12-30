"""MCP tool schemas and constants."""

from __future__ import annotations

from typing import Any

_DEFAULT_LIMIT = 25
_MAX_LIMIT = 200
_MIN_SEVERITY_VALUES = ("fix_now", "fix_soon", "minor")
_FAIL_ON_VALUES = ("fix_now", "fix_soon", "minor", "none")
_MAP_RESPONSE_BUDGET = 32_000
_MAP_MAX_CLUSTERS = 40
_MAP_MAX_FLOWS = 20
_MAP_MAX_READING_ORDER = 8
_MAP_MAX_TRACE_FINDINGS = 20


def _budget_schema_properties() -> dict[str, Any]:
    return {
        "limit": {
            "type": "integer",
            "minimum": 1,
            "maximum": _MAX_LIMIT,
            "default": _DEFAULT_LIMIT,
            "description": (
                "Maximum number of findings to return (default 25, hard cap 200)."
            ),
        },
        "offset": {
            "type": "integer",
            "minimum": 0,
            "default": 0,
            "description": "Number of matching findings to skip before returning.",
        },
        "min_severity": {
            "type": "string",
            "enum": list(_MIN_SEVERITY_VALUES),
            "description": "Lowest severity to include; omitted means every severity.",
        },
        "summary_only": {
            "type": "boolean",
            "default": False,
            "description": (
                "Return summary and readiness with an empty findings array."
            ),
        },
    }



_TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "vibecheck_scan",
        "description": (
            "Scan a local project for security and code-quality findings. Returns a "
            "complete canonical ScanReport and the deterministic exit code."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Local project file or directory to scan.",
                },
                "offline": {
                    "type": "boolean",
                    "default": True,
                    "description": "Disable outbound network lookups.",
                },
                "fail_on": {
                    "type": "string",
                    "enum": list(_FAIL_ON_VALUES),
                    "default": "fix_now",
                    "description": "Lowest severity that makes the exit code 1.",
                },
                **_budget_schema_properties(),
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vibecheck_verify",
        "description": (
            "Verify baseline findings against the current project and detect "
            "anti-cheat regressions. Provide exactly one of baseline_json or git_base."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Local project file or directory to verify.",
                },
                "baseline_json": {
                    "type": ["string", "null"],
                    "description": (
                        "A JSON object or legacy array containing baseline findings."
                    ),
                },
                "git_base": {
                    "type": ["string", "null"],
                    "minLength": 1,
                    "description": "Git ref to diff the current tree against.",
                },
                "offline": {
                    "type": "boolean",
                    "default": True,
                    "description": "Disable outbound network lookups.",
                },
                "fail_on": {
                    "type": "string",
                    "enum": list(_FAIL_ON_VALUES),
                    "default": "fix_now",
                    "description": "Lowest severity that makes the exit code 1.",
                },
                **_budget_schema_properties(),
            },
            "required": ["path"],
            "oneOf": [
                {
                    "required": ["baseline_json"],
                    "properties": {
                        "baseline_json": {"type": "string", "minLength": 1},
                        "git_base": {"type": "null"},
                    },
                },
                {
                    "required": ["git_base"],
                    "properties": {
                        "git_base": {"type": "string", "minLength": 1},
                        "baseline_json": {"type": "null"},
                    },
                },
            ],
            "additionalProperties": False,
        },
    },
    {
        "name": "vibecheck_explain_rule",
        "description": (
            "Explain one canonical VibeCheck rule in plain English, including its "
            "consequences and remediation."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "rule_id": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Canonical rule ID, for example vibecheck.secrets.hardcoded.",
                }
            },
            "required": ["rule_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vibecheck_check_packages",
        "description": (
            "Inspect declared packages for nonexistent, newly registered, or "
            "typosquatted names."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Local project file or directory to inspect.",
                },
                "offline": {
                    "type": "boolean",
                    "default": False,
                    "description": "Disable registry lookups and use bundled data only.",
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vibecheck_deploy_readiness",
        "description": (
            "Return the deploy readiness banner, reasons, and scan summary without "
            "writing any target files."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Local project file or directory to scan.",
                },
                "offline": {
                    "type": "boolean",
                    "default": True,
                    "description": "Disable outbound network lookups.",
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vibecheck_map",
        "description": (
            "Return a token-budgeted, redacted RepoGraph 2.1 architecture summary "
            "(nodes, edges, clusters, flows, reading order, scorecards) without "
            "writing any target files."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Local project file or directory to map.",
                },
                "offline": {
                    "type": "boolean",
                    "default": True,
                    "description": "Disable outbound network lookups.",
                },
                "detail": {
                    "type": "string",
                    "enum": ["auto", "clustered", "full"],
                    "default": "clustered",
                    "description": (
                        "Node detail level; auto resolves to full when the graph "
                        "fits within max_nodes."
                    ),
                },
                "max_nodes": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 500,
                    "default": 60,
                    "description": "Maximum number of nodes to return (hard cap 500).",
                },
                "lens": {
                    "type": ["string", "null"],
                    "enum": [
                        None,
                        "reliability",
                        "boundaries",
                        "architecture",
                        "ops",
                        "all",
                    ],
                    "default": None,
                    "description": (
                        "Optional production lens to run; null returns no lens "
                        "findings or scorecards."
                    ),
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vibecheck_trace_flow",
        "description": (
            "Return the bounded neighborhood of one node in the RepoGraph 2.1: "
            "upstream callers, downstream targets, flows, env, external services, "
            "data tables, and findings."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Local project file or directory to trace.",
                },
                "target": {
                    "type": "string",
                    "minLength": 1,
                    "description": (
                        "Node ID, file path, route path, or a case-insensitive "
                        "substring of a label, file, or node ID."
                    ),
                },
                "offline": {
                    "type": "boolean",
                    "default": True,
                    "description": "Disable outbound network lookups.",
                },
            },
            "required": ["path", "target"],
            "additionalProperties": False,
        },
    },
)
