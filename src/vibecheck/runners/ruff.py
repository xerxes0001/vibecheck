"""Ruff runner: Python syntax and curated error-class findings only.

Ruff is always invoked isolated (no project config, no gitignore trust, no
project cache) with an explicit select list and JSON output. Raw diagnostic
messages, fixes and URLs are discarded; snippets are read and masked by
VibeCheck from the project files.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from .. import proc
from ..detect import ProjectInfo
from ..models import CheckStatus
from . import base

TOOL_ID = "ruff"
RUFF_SELECT = "F401,F811,F821,F822,F823,F841,F601,F602,F631,F632,F633,F701,F702,F704,F706,F722,F901"
RUFF_RULE_CODES: tuple[str, ...] = (*RUFF_SELECT.split(","), "invalid-syntax")

_CODE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]*$")


def _failed(
    reason_code: str,
    reason: str,
    version: str | None,
    findings: list[base.RawFinding] | None = None,
) -> base.RunnerOutcome:
    return base.RunnerOutcome(
        tool=TOOL_ID,
        status=CheckStatus.FAILED,
        reason_code=reason_code,
        reason=reason,
        raw_findings=list(findings or []),
        version=version,
    )


def run(project: ProjectInfo, sandbox: Path, *, offline: bool) -> base.RunnerOutcome:
    """Run Ruff in isolated mode and return normalized raw findings."""
    del offline
    if not project.python_files:
        return base.RunnerOutcome(
            tool=TOOL_ID,
            status=CheckStatus.NOT_APPLICABLE,
            reason_code="no_python_files",
            reason="No Python files were found in this project.",
        )

    try:
        ruff_exe = base.resolve_path_executable("ruff", project.root)
    except Exception:
        ruff_exe = None
    if ruff_exe is None:
        return base.RunnerOutcome(
            tool=TOOL_ID,
            status=CheckStatus.SKIPPED,
            reason_code="tool_missing",
            reason=(
                "Ruff was not found on PATH. Install Ruff 0.17.8 in VibeCheck's Python environment."
            ),
        )

    version = base.probe_version([str(ruff_exe), "--version"])
    sandbox_path = Path(sandbox)
    try:
        env = base.sandbox_env(sandbox_path)
        argv = [
            str(ruff_exe),
            "check",
            "--isolated",
            "--no-cache",
            "--cache-dir",
            str(sandbox_path / "ruff-cache"),
            "--no-respect-gitignore",
            "--select",
            RUFF_SELECT,
            "--output-format",
            "json",
            "--",
            str(project.root),
        ]
        result = proc.run(argv, cwd=sandbox_path, timeout=60, env=env)
    except (OSError, ValueError):
        return _failed("tool_error", "Ruff could not be started.", version)
    except Exception:
        return _failed("tool_error", "Ruff could not be started.", version)

    return _parse_result(project, result, version)


def _parse_entry(project: ProjectInfo, item: object) -> base.RawFinding | None:
    if not isinstance(item, dict):
        return None
    code = item.get("code")
    if not isinstance(code, str) or not code or _CODE_RE.fullmatch(code) is None:
        return None
    filename = item.get("filename")
    if not isinstance(filename, str) or not filename:
        return None
    rel_file = base.normalize_project_rel(filename, project.root)
    if rel_file is None:
        return None
    location = item.get("location")
    if not isinstance(location, dict):
        return None
    row = location.get("row")
    if isinstance(row, bool) or not isinstance(row, int) or row < 1:
        return None

    end_line: int | None = None
    end_location = item.get("end_location")
    if isinstance(end_location, dict):
        end_row = end_location.get("row")
        if isinstance(end_row, int) and not isinstance(end_row, bool) and end_row >= row:
            end_line = end_row

    try:
        return base.RawFinding(
            tool=TOOL_ID,
            rule=f"ruff/{code}",
            file=rel_file,
            line=row,
            end_line=end_line,
            snippet=base.read_snippet(project.root, rel_file, row),
        )
    except (TypeError, ValueError):
        return None


def _parse_result(
    project: ProjectInfo,
    result: proc.ProcResult,
    version: str | None,
) -> base.RunnerOutcome:
    findings: list[base.RawFinding] = []
    invalid_json = False
    malformed = False
    payload_list: list[object] | None = None

    if not result.stdout.strip():
        invalid_json = True
    else:
        try:
            payload = json.loads(result.stdout)
        except (ValueError, TypeError):
            invalid_json = True
        else:
            if isinstance(payload, list):
                payload_list = payload
            else:
                invalid_json = True

    if payload_list is not None:
        for item in payload_list:
            finding = _parse_entry(project, item)
            if finding is None:
                malformed = True
            else:
                findings.append(finding)

    if result.timed_out:
        return _failed("timeout", "Ruff did not finish in time.", version, findings)
    if result.truncated:
        return _failed(
            "invalid_output",
            "Ruff returned more output than VibeCheck can read safely.",
            version,
            findings,
        )
    if result.returncode not in (0, 1):
        return _failed(
            "unexpected_exit",
            "Ruff ended with an unexpected error.",
            version,
            findings,
        )
    if invalid_json:
        return _failed(
            "invalid_output",
            "Ruff returned output that VibeCheck could not read.",
            version,
        )
    if malformed:
        return _failed(
            "malformed_output",
            "Ruff returned some results that VibeCheck could not read.",
            version,
            findings,
        )
    return base.RunnerOutcome(
        tool=TOOL_ID,
        status=CheckStatus.RAN,
        raw_findings=findings,
        version=version,
    )
