"""Bandit runner: curated Python security checks with a bundled config only.

Bandit is invoked through VibeCheck's Python interpreter with ``-I`` and the
bundled ``rules/bandit.ini`` so project ``.bandit`` files are never loaded.
Inline ``# nosec`` comments are ignored and the source ``code`` field is
discarded; snippets come from VibeCheck's own masked reader.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from .. import masking, paths, proc
from ..detect import ProjectInfo
from ..models import CheckStatus
from . import base

TOOL_ID = "bandit"
BANDIT_TESTS = (
    "B102,B103,B104,B105,B106,B107,B108,B110,B112,B301,B302,B303,"
    "B307,B311,B314,B501,B601,B602,B605,B607,B608,B611,B701"
)
BANDIT_TEST_IDS: tuple[str, ...] = tuple(BANDIT_TESTS.split(","))
BANDIT_EXCLUDES = ".git,.svn,.hg,.venv,venv,node_modules,dist,build,.tox,.eggs,__pycache__,*.egg"
BANDIT_INI_PATH = Path(__file__).resolve().parent.parent / "rules" / "bandit.ini"

_TEST_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]*$")
_REPORT_MAX_BYTES = 20 * 1024 * 1024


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


def _read_and_delete_report(path: Path) -> str | None:
    try:
        if path.is_symlink() or not path.is_file():
            return None
        if path.stat().st_size > _REPORT_MAX_BYTES:
            return None
        return paths.read_text_bounded(path, _REPORT_MAX_BYTES)
    except (OSError, RuntimeError, ValueError):
        return None
    finally:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass


def _discard_report(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


def _end_line_from_range(raw_range: object, line: int) -> int | None:
    if not isinstance(raw_range, list) or not raw_range:
        return None
    last = raw_range[-1]
    if isinstance(last, int) and not isinstance(last, bool) and last >= line:
        return last
    return None


def _parse_entry(project: ProjectInfo, item: object) -> base.RawFinding | None:
    if not isinstance(item, dict):
        return None
    filename = item.get("filename")
    if not isinstance(filename, str) or not filename:
        return None
    rel_file = base.normalize_project_rel(filename, project.root)
    if rel_file is None:
        return None
    test_id = item.get("test_id")
    if not isinstance(test_id, str) or not test_id or _TEST_ID_RE.fullmatch(test_id) is None:
        return None
    line_number = item.get("line_number")
    if isinstance(line_number, bool) or not isinstance(line_number, int) or line_number < 1:
        return None
    confidence_raw = item.get("issue_confidence")
    if not isinstance(confidence_raw, str) or not confidence_raw.strip():
        return None
    confidence = masking.sanitize_text(confidence_raw, max_len=32).strip().upper()
    if not confidence:
        return None
    end_line = _end_line_from_range(item.get("line_range"), line_number)
    try:
        return base.RawFinding(
            tool=TOOL_ID,
            rule=f"bandit/{test_id}",
            file=rel_file,
            line=line_number,
            end_line=end_line,
            snippet=base.read_snippet(project.root, rel_file, line_number),
            metadata={"tool_confidence": confidence},
        )
    except (TypeError, ValueError):
        return None


def _parse_report(
    project: ProjectInfo,
    text: str | None,
    result: proc.ProcResult,
    version: str | None,
) -> base.RunnerOutcome:
    timed_out = result.timed_out
    truncated = result.truncated
    exit_ok = result.returncode in (0, 1)

    if text is None:
        if timed_out:
            return _failed("timeout", "Bandit did not finish in time.", version)
        if not exit_ok:
            return _failed(
                "unexpected_exit",
                "Bandit ended with an unexpected error.",
                version,
            )
        if truncated:
            return _failed(
                "invalid_output",
                "Bandit returned more output than VibeCheck can read safely.",
                version,
            )
        return _failed(
            "missing_output",
            "Bandit did not write a report VibeCheck could read.",
            version,
        )

    invalid_output = False
    malformed = False
    errors_present = False
    findings: list[base.RawFinding] = []
    try:
        payload = json.loads(text)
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
                errors_present = len(errors_raw) > 0
                for item in results_raw:
                    finding = _parse_entry(project, item)
                    if finding is None:
                        malformed = True
                    else:
                        findings.append(finding)

    if timed_out:
        return _failed("timeout", "Bandit did not finish in time.", version, findings)
    if truncated:
        return _failed(
            "invalid_output",
            "Bandit returned more output than VibeCheck can read safely.",
            version,
            findings,
        )
    if not exit_ok:
        return _failed(
            "unexpected_exit",
            "Bandit ended with an unexpected error.",
            version,
            findings,
        )
    if invalid_output:
        return _failed(
            "invalid_output",
            "Bandit returned output that VibeCheck could not read.",
            version,
        )
    if malformed:
        return _failed(
            "malformed_output",
            "Bandit returned some results that VibeCheck could not read.",
            version,
            findings,
        )
    if errors_present:
        return _failed(
            "tool_errors",
            "Bandit reported errors for some files, so this check is incomplete.",
            version,
            findings,
        )
    return base.RunnerOutcome(
        tool=TOOL_ID,
        status=CheckStatus.RAN,
        raw_findings=findings,
        version=version,
    )


def run(project: ProjectInfo, sandbox: Path, *, offline: bool) -> base.RunnerOutcome:
    """Run Bandit with the bundled ini and parse its sandboxed JSON report."""
    del offline
    if not project.python_files:
        return base.RunnerOutcome(
            tool=TOOL_ID,
            status=CheckStatus.NOT_APPLICABLE,
            reason_code="no_python_files",
            reason="No Python files were found in this project.",
        )

    try:
        resolved = base.resolve_python_tool("bandit", "bandit", project.root)
    except Exception:
        resolved = None
    if resolved is None:
        return base.RunnerOutcome(
            tool=TOOL_ID,
            status=CheckStatus.SKIPPED,
            reason_code="tool_missing",
            reason=(
                "Bandit was not found in VibeCheck's Python environment or on PATH. "
                "Install Bandit 1.9.4 in the same Python as VibeCheck."
            ),
        )
    prefix, version = resolved
    sandbox_path = Path(sandbox)
    report_path = sandbox_path / "bandit.json"
    try:
        env = base.sandbox_env(sandbox_path)
        _discard_report(report_path)
        argv = [
            *prefix,
            "-r",
            str(project.root),
            "-x",
            BANDIT_EXCLUDES,
            "-f",
            "json",
            "-o",
            str(report_path),
            "-n",
            "0",
            "--ini",
            str(BANDIT_INI_PATH),
            "--ignore-nosec",
            "-t",
            BANDIT_TESTS,
        ]
        result = proc.run(argv, cwd=sandbox_path, timeout=60, env=env)
    except (OSError, ValueError):
        _discard_report(report_path)
        return _failed("tool_error", "Bandit could not be started.", version)
    except Exception:
        _discard_report(report_path)
        return _failed("tool_error", "Bandit could not be started.", version)

    text = _read_and_delete_report(report_path)
    return _parse_report(project, text, result, version)
