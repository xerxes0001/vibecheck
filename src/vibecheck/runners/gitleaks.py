"""Gitleaks runner: curated secret rules over a filtered staged copy only.

Gitleaks is a local standalone binary resolved from PATH. It always scans a
fresh copy-only stage with VibeCheck's bundled config, an empty trusted ignore
directory and full report redaction. The JSON report lives only in the
sandbox, is read bounded and deleted immediately; raw ``Match``/``Secret`` and
all other tool-supplied fields are discarded. Snippets come solely from
VibeCheck's masked project reader.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
from pathlib import Path

from .. import paths, proc, staging
from ..detect import ProjectInfo
from ..models import CheckStatus
from . import base

TOOL_ID = "gitleaks"
GITLEAKS_CONFIG_PATH = Path(__file__).resolve().parent.parent / "rules" / "gitleaks.toml"
GITLEAKS_TIMEOUT_SECONDS = 90.0

_REPORT_MAX_BYTES = 20 * 1024 * 1024
_RULE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")

_TOOL_MISSING_REASON = (
    "Gitleaks was not found on PATH. Install Gitleaks 8.30.1 as a standalone "
    "program and make sure it is available on PATH."
)
_STAGE_LIMIT_REASON = "The project is too large to scan safely with Gitleaks."
_STAGE_ERROR_REASON = "VibeCheck could not prepare a safe copy of the project for Gitleaks."
_TOOL_ERROR_REASON = "Gitleaks could not be started."
_TIMEOUT_REASON = "Gitleaks did not finish in time."
_TRUNCATED_REASON = "Gitleaks returned more output than VibeCheck can read safely."
_UNEXPECTED_EXIT_REASON = "Gitleaks ended with an unexpected error."
_MISSING_OUTPUT_REASON = "Gitleaks did not write a report VibeCheck could read."
_INVALID_OUTPUT_REASON = "Gitleaks returned output that VibeCheck could not read."
_MALFORMED_OUTPUT_REASON = "Gitleaks returned some results that VibeCheck could not read."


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


def _remove_path(path: Path) -> None:
    """Remove a sandbox file, symlink, or directory without following links."""
    try:
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path, ignore_errors=True)
            return
    except OSError:
        pass
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


def _remove_stage(path: Path) -> None:
    try:
        if path.is_symlink():
            path.unlink(missing_ok=True)
            return
        shutil.rmtree(path, ignore_errors=True)
    except OSError:
        pass


def _read_and_delete_report(path: Path) -> str | None:
    try:
        try:
            info = os.lstat(path)
        except OSError:
            return None
        if not stat.S_ISREG(info.st_mode):
            return None
        if info.st_size > _REPORT_MAX_BYTES:
            return None
        return paths.read_text_bounded(path, _REPORT_MAX_BYTES)
    except (OSError, RuntimeError, ValueError):
        return None
    finally:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass


def _parse_entry(
    project: ProjectInfo,
    stage_root: Path,
    item: object,
) -> base.RawFinding | None:
    if not isinstance(item, dict):
        return None
    rule_id = item.get("RuleID")
    if not isinstance(rule_id, str) or _RULE_ID_RE.fullmatch(rule_id) is None:
        return None
    rel_file = staging.project_relative_from_stage(stage_root, item.get("File"))
    if rel_file is None:
        return None
    start_line = item.get("StartLine")
    if isinstance(start_line, bool) or not isinstance(start_line, int) or start_line < 1:
        return None

    end_line: int | None = None
    if "EndLine" in item:
        end_raw = item.get("EndLine")
        if isinstance(end_raw, bool) or not isinstance(end_raw, int) or end_raw < start_line:
            return None
        end_line = end_raw

    try:
        return base.RawFinding(
            tool=TOOL_ID,
            rule=f"{TOOL_ID}/{rule_id}",
            file=rel_file,
            line=start_line,
            end_line=end_line,
            snippet=base.read_snippet(project.root, rel_file, start_line),
        )
    except (TypeError, ValueError):
        return None


def _parse_report(
    project: ProjectInfo,
    stage_root: Path,
    text: str | None,
    result: proc.ProcResult,
    version: str | None,
) -> base.RunnerOutcome:
    findings: list[base.RawFinding] = []
    invalid_output = False
    malformed = False

    if text is not None:
        try:
            payload = json.loads(text)
        except (ValueError, TypeError):
            invalid_output = True
        else:
            if not isinstance(payload, list):
                invalid_output = True
            else:
                for item in payload:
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
    if text is None:
        return _failed("missing_output", _MISSING_OUTPUT_REASON, version)
    if invalid_output:
        return _failed("invalid_output", _INVALID_OUTPUT_REASON, version)
    if malformed:
        return _failed("malformed_output", _MALFORMED_OUTPUT_REASON, version, findings)
    if result.returncode == 1 and not findings:
        return _failed("unexpected_exit", _UNEXPECTED_EXIT_REASON, version, findings)
    return base.RunnerOutcome(
        tool=TOOL_ID,
        status=CheckStatus.RAN,
        raw_findings=findings,
        version=version,
    )


def run(project: ProjectInfo, sandbox: Path, *, offline: bool = False) -> base.RunnerOutcome:
    """Run Gitleaks on a filtered stage with the bundled curated config."""
    del offline
    try:
        gitleaks_exe = base.resolve_path_executable("gitleaks", project.root)
    except Exception:
        gitleaks_exe = None
    if gitleaks_exe is None:
        return _skipped("tool_missing", _TOOL_MISSING_REASON)

    try:
        version = base.probe_version([str(gitleaks_exe), "version"])
    except Exception:
        version = None

    sandbox_path = Path(sandbox)
    stage_root = sandbox_path / "stage-gitleaks"
    report_path = sandbox_path / "gitleaks.json"
    empty_ignore_dir = sandbox_path / "empty-gitleaks-ignore"

    try:
        try:
            env = base.sandbox_env(sandbox_path)
        except Exception:
            return _failed(
                "tool_error",
                "VibeCheck could not prepare the scanner workspace for Gitleaks.",
                version,
            )

        try:
            staged = staging.stage_project(project.root, stage_root)
        except staging.StageError as exc:
            if exc.reason_code == "stage_limit_exceeded":
                return _skipped("stage_limit_exceeded", _STAGE_LIMIT_REASON)
            return _failed("stage_error", _STAGE_ERROR_REASON, version)
        except Exception:
            return _failed("stage_error", _STAGE_ERROR_REASON, version)
        stage_root = staged.path

        try:
            _remove_path(empty_ignore_dir)
            empty_ignore_dir.mkdir(parents=True, exist_ok=False)
            _remove_path(report_path)
        except OSError:
            return _failed(
                "tool_error",
                "VibeCheck could not prepare the scanner workspace for Gitleaks.",
                version,
            )

        argv = [
            str(gitleaks_exe),
            "dir",
            str(stage_root),
            "--config",
            str(GITLEAKS_CONFIG_PATH),
            "--report-format",
            "json",
            "--report-path",
            str(report_path),
            "--redact=100",
            "--ignore-gitleaks-allow",
            "--gitleaks-ignore-path",
            str(empty_ignore_dir),
            "--no-banner",
            "--no-color",
            "--max-target-megabytes",
            "10",
            "--timeout",
            "60",
        ]
        try:
            result = proc.run(
                argv,
                cwd=sandbox_path,
                timeout=GITLEAKS_TIMEOUT_SECONDS,
                env=env,
            )
        except (OSError, ValueError):
            return _failed("tool_error", _TOOL_ERROR_REASON, version)
        except Exception:
            return _failed("tool_error", _TOOL_ERROR_REASON, version)

        text = _read_and_delete_report(report_path)
        return _parse_report(project, stage_root, text, result, version)
    finally:
        _remove_stage(stage_root)
        _remove_path(report_path)
        _remove_path(empty_ignore_dir)
