"""Semgrep runner: bundled local rules over a filtered staged copy only.

Semgrep is resolved from the same Python environment first and then from PATH.
It scans a fresh copy-only stage with VibeCheck's bundled local rules, never
``auto`` or registry configs, with metrics and version checks disabled and
gitignore/semgrepignore trust disabled. Only advisory data fields are read
from stdout JSON; raw messages, matched lines, metavariables, fixes and errors
are discarded. Snippets come solely from VibeCheck's masked project reader.
"""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

from .. import proc, staging
from ..detect import ProjectInfo
from ..models import CheckStatus
from . import base

TOOL_ID = "semgrep"
SEMGREP_CONFIG_PATH = Path(__file__).resolve().parent.parent / "rules" / "semgrep" / "vibecheck.yml"
SEMGREP_TIMEOUT_SECONDS = 120.0

_CHECK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")

_NOT_APPLICABLE_REASON = "No Python or JavaScript/TypeScript files were found in this project."
_TOOL_MISSING_REASON = (
    "Semgrep was not found in VibeCheck's Python environment or on PATH. "
    "Install Semgrep 1.190.0 in the same Python as VibeCheck."
)
_STAGE_LIMIT_REASON = "The project is too large to scan safely with Semgrep."
_STAGE_ERROR_REASON = "VibeCheck could not prepare a safe copy of the project for Semgrep."
_TOOL_ERROR_REASON = "Semgrep could not be started."
_TIMEOUT_REASON = "Semgrep did not finish in time."
_TRUNCATED_REASON = "Semgrep returned more output than VibeCheck can read safely."
_UNEXPECTED_EXIT_REASON = "Semgrep ended with an unexpected error."
_INVALID_OUTPUT_REASON = "Semgrep returned output that VibeCheck could not read."
_MALFORMED_OUTPUT_REASON = "Semgrep returned some results that VibeCheck could not read."
_TOOL_ERRORS_REASON = "Semgrep reported errors for some files, so this check is incomplete."


def _skipped(reason_code: str, reason: str) -> base.RunnerOutcome:
    return base.RunnerOutcome(
        tool=TOOL_ID,
        status=CheckStatus.SKIPPED,
        reason_code=reason_code,
        reason=reason,
    )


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


def _remove_stage(path: Path) -> None:
    try:
        if path.is_symlink():
            path.unlink(missing_ok=True)
            return
        shutil.rmtree(path, ignore_errors=True)
    except OSError:
        pass


def _parse_entry(
    project: ProjectInfo,
    stage_root: Path,
    item: object,
) -> base.RawFinding | None:
    if not isinstance(item, dict):
        return None
    check_id = item.get("check_id")
    if not isinstance(check_id, str) or _CHECK_ID_RE.fullmatch(check_id) is None:
        return None
    rel_file = staging.project_relative_from_stage(stage_root, item.get("path"))
    if rel_file is None:
        return None
    start = item.get("start")
    if not isinstance(start, dict):
        return None
    start_line = start.get("line")
    if isinstance(start_line, bool) or not isinstance(start_line, int) or start_line < 1:
        return None

    end_line: int | None = None
    if "end" in item:
        end = item.get("end")
        if not isinstance(end, dict):
            return None
        end_raw = end.get("line")
        if (
            isinstance(end_raw, bool)
            or not isinstance(end_raw, int)
            or end_raw < 1
            or end_raw < start_line
        ):
            return None
        end_line = end_raw

    try:
        return base.RawFinding(
            tool=TOOL_ID,
            rule=f"{TOOL_ID}/{check_id}",
            file=rel_file,
            line=start_line,
            end_line=end_line,
            snippet=base.read_snippet(project.root, rel_file, start_line),
        )
    except (TypeError, ValueError):
        return None


def _parse_output(
    project: ProjectInfo,
    stage_root: Path,
    result: proc.ProcResult,
    version: str | None,
) -> base.RunnerOutcome:
    findings: list[base.RawFinding] = []
    invalid_output = False
    malformed = False
    errors_present = False
    raw_results: list[object] | None = None

    if not result.stdout.strip():
        invalid_output = True
    else:
        try:
            payload = json.loads(result.stdout)
        except (ValueError, TypeError):
            invalid_output = True
        else:
            if not isinstance(payload, dict):
                invalid_output = True
            else:
                results_raw = payload.get("results")
                errors_raw = payload.get("errors")
                if not isinstance(results_raw, list) or not isinstance(errors_raw, list):
                    invalid_output = True
                else:
                    raw_results = results_raw
                    errors_present = len(errors_raw) > 0

    if raw_results is not None:
        for item in raw_results:
            finding = _parse_entry(project, stage_root, item)
            if finding is None:
                malformed = True
            else:
                findings.append(finding)

    if result.timed_out:
        return _failed("timeout", _TIMEOUT_REASON, version, findings)
    if result.truncated:
        return _failed("invalid_output", _TRUNCATED_REASON, version, findings)
    if result.returncode not in (0, 1):
        return _failed("unexpected_exit", _UNEXPECTED_EXIT_REASON, version, findings)
    if invalid_output or raw_results is None:
        return _failed("invalid_output", _INVALID_OUTPUT_REASON, version)
    if malformed:
        return _failed("malformed_output", _MALFORMED_OUTPUT_REASON, version, findings)
    if errors_present:
        return _failed("tool_errors", _TOOL_ERRORS_REASON, version, findings)
    if result.returncode == 1 and not raw_results:
        return _failed("unexpected_exit", _UNEXPECTED_EXIT_REASON, version, findings)
    return base.RunnerOutcome(
        tool=TOOL_ID,
        status=CheckStatus.RAN,
        raw_findings=findings,
        version=version,
    )


def run(project: ProjectInfo, sandbox: Path, *, offline: bool = False) -> base.RunnerOutcome:
    """Run Semgrep with bundled local rules on a filtered stage."""
    del offline
    if not project.python_files and not project.javascript_files:
        return base.RunnerOutcome(
            tool=TOOL_ID,
            status=CheckStatus.NOT_APPLICABLE,
            reason_code="no_python_or_javascript_files",
            reason=_NOT_APPLICABLE_REASON,
        )

    try:
        resolved = base.resolve_python_tool("semgrep", "semgrep", project.root)
    except Exception:
        resolved = None
    if resolved is None:
        return _skipped("tool_missing", _TOOL_MISSING_REASON)
    prefix, version = resolved

    sandbox_path = Path(sandbox)
    stage_root = sandbox_path / "stage-semgrep"
    try:
        try:
            env = base.sandbox_env(sandbox_path)
        except Exception:
            return _failed(
                "tool_error",
                "VibeCheck could not prepare the scanner workspace for Semgrep.",
                version,
            )
        env["SEMGREP_SEND_METRICS"] = "off"
        env["SEMGREP_ENABLE_VERSION_CHECK"] = "0"

        try:
            staged = staging.stage_project(project.root, stage_root)
        except staging.StageError as exc:
            if exc.reason_code == "stage_limit_exceeded":
                return _skipped("stage_limit_exceeded", _STAGE_LIMIT_REASON)
            return _failed("stage_error", _STAGE_ERROR_REASON, version)
        except Exception:
            return _failed("stage_error", _STAGE_ERROR_REASON, version)
        stage_root = staged.path

        argv = [
            *prefix,
            "scan",
            "--config",
            str(SEMGREP_CONFIG_PATH),
            "--json",
            "--error",
            "--metrics=off",
            "--disable-version-check",
            "--no-git-ignore",
            "--disable-nosem",
            "--x-ignore-semigrepignore-files",
            "--no-autofix",
            "--exclude",
            ".git",
            "--exclude",
            "node_modules",
            "--exclude",
            ".venv",
            "--exclude",
            "venv",
            "--exclude",
            "dist",
            "--exclude",
            "build",
            "--timeout",
            "15",
            ".",
        ]
        try:
            result = proc.run(
                argv,
                cwd=stage_root,
                timeout=SEMGREP_TIMEOUT_SECONDS,
                env=env,
            )
        except (OSError, ValueError):
            return _failed("tool_error", _TOOL_ERROR_REASON, version)
        except Exception:
            return _failed("tool_error", _TOOL_ERROR_REASON, version)

        return _parse_output(project, stage_root, result, version)
    finally:
        _remove_stage(stage_root)
