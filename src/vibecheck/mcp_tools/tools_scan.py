"""Scan, verify, rule, package, and readiness MCP handlers."""

from __future__ import annotations

import contextlib
import os
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from vibecheck.mcp_tools.envelopes import (
    _apply_finding_window,
    _redact_structured,
    _scan_exit_code,
    _verify_exit_code,
)
from vibecheck.mcp_tools.schemas import _TOOLS
from vibecheck.mcp_tools.service import (
    _config_root,
    _inspect_packages_service,
    _load_service_config,
    _rule_metadata,
    _run_scan_service,
    _run_verify_service,
)
from vibecheck.mcp_tools.validation import (
    _budget_arguments,
    _require_existing_path,
)
from vibecheck.models import (
    PackageCheckReport,
    ScanReport,
    VerifyReport,
    model_to_dict,
)
from vibecheck.redaction import redact_scan_report


def _tool_scan(arguments: Mapping[str, Any]) -> dict[str, Any]:
    target = _require_existing_path(arguments["path"])
    config = _load_service_config(
        _config_root(target), offline=bool(arguments["offline"])
    )
    report = _run_scan_service(target, config)
    if not isinstance(report, ScanReport):
        raise TypeError("scan service returned an invalid report")
    redacted = redact_scan_report(report)
    page, pagination = _apply_finding_window(
        redacted.findings,
        severity_of=lambda finding: finding.severity,
        **_budget_arguments(arguments),
    )
    payload = model_to_dict(redacted)
    if not isinstance(payload, dict):
        raise TypeError("scan report serialization failed")
    payload["findings"] = [model_to_dict(item) for item in page]
    return {
        "report": payload,
        "exit_code": _scan_exit_code(redacted, arguments["fail_on"]),
        "pagination": pagination,
    }


def _tool_verify(arguments: Mapping[str, Any]) -> dict[str, Any]:
    target = _require_existing_path(arguments["path"])
    config = _load_service_config(
        _config_root(target), offline=bool(arguments["offline"])
    )
    baseline = arguments.get("baseline_json")
    git_base = arguments.get("git_base")
    if baseline is not None:
        descriptor, temp_name = tempfile.mkstemp(
            prefix="vibecheck-baseline-", suffix=".json"
        )
        against: Path | None = Path(temp_name)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(baseline)
            report = _run_verify_service(
                target, against=against, git_base=None, config=config
            )
        finally:
            with contextlib.suppress(OSError):
                Path(temp_name).unlink()
    else:
        report = _run_verify_service(
            target, against=None, git_base=git_base, config=config
        )
    if not isinstance(report, VerifyReport):
        raise TypeError("verify service returned an invalid report")
    structured = _redact_structured(model_to_dict(report))
    if not isinstance(structured, dict):
        raise TypeError("verify report serialization failed")
    serialized_findings = structured.get("findings")
    if not isinstance(serialized_findings, list):
        serialized_findings = []
    page, pagination = _apply_finding_window(
        serialized_findings,
        severity_of=lambda item: (
            item.get("finding", {}).get("severity")
            if isinstance(item, Mapping)
            else None
        ),
        **_budget_arguments(arguments),
    )
    structured["findings"] = page
    return {
        "report": structured,
        "exit_code": _verify_exit_code(report, arguments["fail_on"]),
        "pagination": pagination,
    }


def _tool_explain_rule(arguments: Mapping[str, Any]) -> dict[str, Any]:
    metadata = _rule_metadata(arguments["rule_id"])
    return {"rule": _redact_structured(model_to_dict(metadata))}


def _tool_check_packages(arguments: Mapping[str, Any]) -> dict[str, Any]:
    target = _require_existing_path(arguments["path"])
    offline = bool(arguments["offline"])
    config = _load_service_config(_config_root(target), offline=offline)
    report = _inspect_packages_service(target, offline=offline, config=config)
    if not isinstance(report, PackageCheckReport):
        raise TypeError("package service returned an invalid report")
    return {"report": _redact_structured(model_to_dict(report))}


def _tool_deploy_readiness(arguments: Mapping[str, Any]) -> dict[str, Any]:
    target = _require_existing_path(arguments["path"])
    config = _load_service_config(
        _config_root(target), offline=bool(arguments["offline"])
    )
    report = _run_scan_service(target, config)
    if not isinstance(report, ScanReport):
        raise TypeError("scan service returned an invalid report")
    redacted = redact_scan_report(report)
    return {
        "readiness": _redact_structured(model_to_dict(redacted.readiness)),
        "summary": _redact_structured(model_to_dict(redacted.summary)),
    }



TOOL_SPECS = tuple(tool for tool in _TOOLS if tool["name"] not in {"vibecheck_map", "vibecheck_trace_flow"})
HANDLERS = {
    "vibecheck_scan": _tool_scan,
    "vibecheck_verify": _tool_verify,
    "vibecheck_explain_rule": _tool_explain_rule,
    "vibecheck_check_packages": _tool_check_packages,
    "vibecheck_deploy_readiness": _tool_deploy_readiness,
}
