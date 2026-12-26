"""Shared runner protocol and safe subprocess helper for external scanners."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, Protocol, runtime_checkable

from vibecheck.models import Finding

# "ran": the tool produced output we could parse.
# "missing": the tool binary could not be found.
# "failed": the tool timed out, crashed, or produced unparseable output.
# "skipped": the check did not apply to this project, so it was not run.
Status = Literal["ran", "missing", "failed", "skipped"]


@dataclass
class ToolResult:
    """Outcome of one scanner invocation.

    On failure ``status`` is ``"missing"`` or ``"failed"`` and ``findings`` is
    always empty. The helper never raises for tool errors.
    """

    status: Status
    findings: list[Finding] = field(default_factory=list)
    stdout: str = ""
    stderr: str = ""
    returncode: int | None = None


@runtime_checkable
class Runner(Protocol):
    """A scanner that inspects a project root and returns findings."""

    name: str

    def run(self, root: str | Path) -> list[Finding]: ...


def resolve_binary(binary: str) -> str | None:
    """Return a runnable path for *binary*, or ``None`` if it cannot be found.

    Searches PATH first, then the directory of the current Python interpreter
    so tools installed in the active virtualenv are found even when it has not
    been activated.
    """
    if not binary:
        return None
    if os.sep in binary or (os.altsep and os.altsep in binary):
        path = Path(binary)
        return str(path) if path.exists() else None
    found = shutil.which(binary)
    if found:
        return found
    sibling = Path(sys.executable).absolute().parent / binary
    if sibling.is_file():
        return str(sibling)
    return None


def run_tool(
    command: Sequence[str],
    parse: Callable[[str], list[Finding]] | None = None,
    *,
    timeout: float = 60.0,
    cwd: str | Path | None = None,
) -> ToolResult:
    """Run *command*, capture stdout, and never raise on tool errors.

    Exit codes 0 and 1 are treated as normal for scanners like ruff and bandit
    (they use 1 to signal "issues found"). Any other exit code, a timeout, a
    missing binary, or a parser error yields a Finding-free result with a
    ``"missing"`` or ``"failed"`` status.
    """
    if not command:
        return ToolResult(status="failed", stderr="empty command")

    executable = resolve_binary(command[0])
    if executable is None:
        return ToolResult(status="missing")
    argv = [executable, *command[1:]]

    try:
        completed = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            cwd=str(cwd) if cwd is not None else None,
        )
    except FileNotFoundError:
        return ToolResult(status="missing")
    except subprocess.TimeoutExpired:
        return ToolResult(status="failed", stderr="tool timed out")
    except OSError as exc:
        return ToolResult(status="failed", stderr=str(exc))

    stdout = completed.stdout or ""
    stderr = completed.stderr or ""

    if completed.returncode not in (0, 1):
        return ToolResult(
            status="failed",
            stdout=stdout,
            stderr=stderr,
            returncode=completed.returncode,
        )

    if parse is None:
        return ToolResult(
            status="ran",
            stdout=stdout,
            stderr=stderr,
            returncode=completed.returncode,
        )

    try:
        findings = parse(stdout)
    except Exception as exc:  # noqa: BLE001 - tool output is untrusted
        return ToolResult(
            status="failed",
            stdout=stdout,
            stderr=str(exc),
            returncode=completed.returncode,
        )

    return ToolResult(
        status="ran",
        findings=findings,
        stdout=stdout,
        stderr=stderr,
        returncode=completed.returncode,
    )


def relative_path(filename: str | None, root: str | Path) -> str | None:
    """Return *filename* relative to *root* when possible, else as given."""
    if not filename:
        return None
    path = Path(filename)
    try:
        return path.resolve().relative_to(Path(root).resolve()).as_posix()
    except (ValueError, OSError):
        return path.as_posix()
