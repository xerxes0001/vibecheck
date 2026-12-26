"""Shared primitives for VibeCheck scanner runners.

This module owns the frozen ``RawFinding``/``RunnerOutcome`` data classes and
the sandbox, snippet, path and tool-resolution helpers used by every runner.
All subprocesses go through :func:`vibecheck.proc.run` with argv lists,
scrubbed environments and absolute executable paths.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import sys
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from .. import masking, paths, proc
from ..models import CheckKind, CheckStatus

__all__ = [
    "RawFinding",
    "RunnerOutcome",
    "sandbox_env",
    "read_snippet",
    "normalize_project_rel",
    "resolve_path_executable",
    "resolve_python_tool",
    "parse_version",
    "probe_version",
]

_VERSION_RE = re.compile(r"\d+\.\d+(?:\.\d+)*")
_SHIM_SUFFIXES = frozenset({".cmd", ".bat"})
_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_MAX_SNIPPET_BYTES = 1_000_000
_PROBE_TIMEOUT_SECONDS = 3.0
# pip-audit's own imports are noticeably heavier; on a slow machine its
# --version probe can exceed 3s even though the tool is healthy.
_SLOW_MODULE_PROBE_TIMEOUTS: dict[str, float] = {"pip_audit": 10.0}
_PROBE_OUTPUT_BYTES = 64 * 1024


def _validate_relative_file(value: object) -> str:
    if not isinstance(value, str):
        raise TypeError(f"file must be a string; got {type(value).__name__}")
    if not value or "\x00" in value:
        raise ValueError("file must be a non-empty project-relative path without NUL bytes")
    if value.startswith("./") or value.startswith("/") or value.startswith("\\"):
        raise ValueError(f"file must be project-relative, not absolute or ./: {value!r}")
    if _DRIVE_RE.match(value):
        raise ValueError(f"file must be project-relative, not an absolute drive path: {value!r}")
    parts = value.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise ValueError(f"file must not contain empty, '.' or '..' path segments: {value!r}")
    return value


def _validate_non_empty_str(value: object, name: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a string; got {type(value).__name__}")
    if not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value


@dataclass
class RawFinding:
    """One unmapped finding emitted by a tool runner."""

    tool: str
    rule: str
    file: str
    line: int
    end_line: int | None = None
    snippet: str = ""
    category: str = ""
    metadata: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.tool = _validate_non_empty_str(self.tool, "tool")
        self.rule = _validate_non_empty_str(self.rule, "rule")
        self.file = _validate_relative_file(self.file)
        if isinstance(self.line, bool) or not isinstance(self.line, int):
            raise TypeError(f"line must be an integer >= 1; got {self.line!r}")
        if self.line < 1:
            raise ValueError(f"line must be >= 1; got {self.line}")
        if self.end_line is not None:
            if isinstance(self.end_line, bool) or not isinstance(self.end_line, int):
                raise TypeError(f"end_line must be an integer >= 1; got {self.end_line!r}")
            if self.end_line < self.line:
                raise ValueError(f"end_line must be >= line; got {self.end_line} < {self.line}")
        if not isinstance(self.snippet, str):
            raise TypeError("snippet must be a string")
        self.snippet = masking.mask_line(self.snippet, max_len=200)
        if not isinstance(self.category, str):
            raise TypeError("category must be a string")
        if not isinstance(self.metadata, dict):
            raise TypeError("metadata must be a dict[str, str]")
        clean_metadata: dict[str, str] = {}
        for key, value in self.metadata.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise TypeError("metadata keys and values must be strings")
            clean_metadata[key] = value
        self.metadata = clean_metadata


@dataclass
class RunnerOutcome:
    """Result of one scanner/check run before merge/explanation."""

    tool: str
    status: CheckStatus
    reason_code: str = ""
    reason: str = ""
    raw_findings: list[RawFinding] = field(default_factory=list)
    version: str | None = None
    note: str = ""
    kind: CheckKind = CheckKind.SCANNER

    def __post_init__(self) -> None:
        self.tool = _validate_non_empty_str(self.tool, "tool")
        try:
            self.status = CheckStatus(self.status)
        except (TypeError, ValueError) as exc:
            raise TypeError(f"invalid check status: {self.status!r}") from exc
        try:
            self.kind = CheckKind(self.kind)
        except (TypeError, ValueError) as exc:
            raise TypeError(f"invalid check kind: {self.kind!r}") from exc
        for name in ("reason_code", "reason", "note"):
            value = getattr(self, name)
            if not isinstance(value, str):
                raise TypeError(f"{name} must be a string")
        if self.version is not None and not isinstance(self.version, str):
            raise TypeError("version must be a string or None")
        if not isinstance(self.raw_findings, list) or not all(
            isinstance(finding, RawFinding) for finding in self.raw_findings
        ):
            raise TypeError("raw_findings must be a list of RawFinding")
        self.raw_findings = list(self.raw_findings)


def sandbox_env(sandbox: Path) -> dict[str, str]:
    """Create sandbox folders and return a scrubbed environment pointing at them."""
    sandbox_path = Path(sandbox)
    home = sandbox_path / "home"
    tmp = sandbox_path / "tmp"
    cache = sandbox_path / "cache"
    config = sandbox_path / "config"
    data = sandbox_path / "data"
    state = sandbox_path / "state"
    for directory in (sandbox_path, home, tmp, cache, config, data, state):
        directory.mkdir(parents=True, exist_ok=True)
    return proc.scrubbed_env(
        {
            "HOME": str(home),
            "USERPROFILE": str(home),
            "TMP": str(tmp),
            "TEMP": str(tmp),
            "TMPDIR": str(tmp),
            "XDG_CACHE_HOME": str(cache),
            "XDG_CONFIG_HOME": str(config),
            "XDG_DATA_HOME": str(data),
            "XDG_STATE_HOME": str(state),
            "NO_COLOR": "1",
            "PYTHONIOENCODING": "utf-8",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
    )


def read_snippet(project_root: Path, rel_file: str, line: int, max_len: int = 200) -> str:
    """Read one project line read-only, mask secrets, and return a safe snippet.

    Files larger than 1 MB, symlink escapes/loops, out-of-range lines, and any
    read error return an empty string instead of raising.
    """
    try:
        if not rel_file or "\x00" in rel_file:
            return ""
        if isinstance(line, bool) or not isinstance(line, int) or line < 1:
            return ""
        if isinstance(max_len, bool) or not isinstance(max_len, int) or max_len < 0:
            return ""
        root = Path(project_root).resolve()
        candidate = Path(rel_file)
        if candidate.is_absolute():
            return ""
        resolved = (root / candidate).resolve()
        if resolved == root or not paths.is_within(resolved, root):
            return ""
        info = os.stat(resolved)
        if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_SNIPPET_BYTES:
            return ""
        with open(resolved, encoding="utf-8", errors="replace") as handle:
            for index, raw_line in enumerate(handle, start=1):
                if index == line:
                    return masking.mask_line(raw_line, max_len=max_len)
                if index > line:
                    return ""
        return ""
    except Exception:
        return ""


def _is_safe_relative_posix(value: str) -> bool:
    if not value or value == "." or "\x00" in value:
        return False
    if value.startswith("/") or _DRIVE_RE.match(value) is not None:
        return False
    return all(part not in {"", ".", ".."} for part in value.split("/"))


def normalize_project_rel(raw_path: str, project_root: Path) -> str | None:
    """Resolve *raw_path* inside *project_root* and return POSIX relative path."""
    try:
        if not isinstance(raw_path, str) or not raw_path or "\x00" in raw_path:
            return None
        root = Path(project_root).resolve()
        raw = Path(raw_path)
        candidate = raw if raw.is_absolute() else root / raw
        resolved = candidate.resolve()
        if resolved == root or not paths.is_within(resolved, root):
            return None
        rel = paths.to_posix_rel(resolved, root)
    except (OSError, RuntimeError, ValueError):
        return None
    if not _is_safe_relative_posix(rel):
        return None
    return rel


def _env_path(env: dict[str, str]) -> str:
    if "PATH" in env:
        return env["PATH"]
    if os.name == "nt":
        for key, value in env.items():
            if key.upper() == "PATH":
                return value
    return ""


def _lexically_within(candidate: Path, root: Path) -> bool:
    try:
        absolute = os.path.abspath(os.fspath(candidate))
        root_text = os.path.abspath(os.fspath(root))
        common = os.path.commonpath([absolute, root_text])
    except (OSError, RuntimeError, ValueError):
        return True
    return os.path.normcase(common) == os.path.normcase(root_text)


def _is_inside_project(path_text: str, project_root: Path) -> bool:
    try:
        root = Path(project_root).resolve()
        candidate = Path(path_text)
        if not candidate.is_absolute():
            candidate = Path(os.path.abspath(os.fspath(candidate)))
        if _lexically_within(candidate, root):
            return True
        resolved = candidate.resolve()
        return paths.is_within(resolved, root)
    except (OSError, RuntimeError, ValueError):
        return True


def resolve_path_executable(name: str, project_root: Path) -> Path | None:
    """Resolve *name* on the scrubbed PATH, rejecting shims and project-local tools."""
    try:
        if not isinstance(name, str) or not name or "\x00" in name:
            return None
        search_path = _env_path(proc.scrubbed_env())
        found = shutil.which(name, path=search_path)
        if not found:
            return None
        candidate = Path(found)
        if candidate.suffix.lower() in _SHIM_SUFFIXES:
            return None
        resolved = candidate.resolve()
        if resolved.suffix.lower() in _SHIM_SUFFIXES or not resolved.is_file():
            return None
        if _is_inside_project(os.fspath(candidate), project_root) or _is_inside_project(
            os.fspath(resolved), project_root
        ):
            return None
        return resolved
    except (OSError, RuntimeError, ValueError, TypeError):
        return None


def parse_version(output: str) -> str | None:
    """Return the first version-like ``\\d+\\.\\d+(?:\\.\\d+)*`` substring."""
    match = _VERSION_RE.search(output)
    return match.group(0) if match else None


def probe_version(argv: Sequence[str], *, timeout: float = _PROBE_TIMEOUT_SECONDS) -> str | None:
    """Run a neutral-cwd version probe through ``proc.run`` and parse its version."""
    try:
        result = proc.run(
            list(argv),
            timeout=timeout,
            env=proc.scrubbed_env(),
            max_output_bytes=_PROBE_OUTPUT_BYTES,
        )
    except (OSError, ValueError):
        return None
    if result.timed_out or result.returncode != 0:
        return None
    return parse_version(result.stdout) or parse_version(result.stderr)


def _probe_prefix(
    argv: list[str], *, timeout: float = _PROBE_TIMEOUT_SECONDS
) -> tuple[bool, str | None]:
    try:
        result = proc.run(
            argv,
            timeout=timeout,
            env=proc.scrubbed_env(),
            max_output_bytes=_PROBE_OUTPUT_BYTES,
        )
    except (OSError, ValueError):
        return False, None
    if result.timed_out or result.returncode != 0:
        return False, None
    return True, parse_version(result.stdout) or parse_version(result.stderr)


def resolve_python_tool(
    module: str,
    executable_name: str,
    project_root: Path,
) -> tuple[list[str], str | None] | None:
    """Resolve a Python module tool via the same venv, else a trusted console script.

    The same-venv form always uses ``[sys.executable, "-I", "-m", module]`` and
    probes ``--version`` in ``proc.run``'s neutral directory. The console
    fallback must be an absolute executable on the scrubbed PATH outside the
    scanned project and is probed the same way. Returns ``(prefix, version)`` or
    ``None`` when the tool is missing or unusable.
    """
    try:
        if not isinstance(module, str) or not module or "\x00" in module:
            return None
        if not isinstance(executable_name, str) or not executable_name:
            return None
        probe_timeout = _SLOW_MODULE_PROBE_TIMEOUTS.get(module, _PROBE_TIMEOUT_SECONDS)
        if sys.executable and not _is_inside_project(sys.executable, project_root):
            prefix = [sys.executable, "-I", "-m", module]
            ok, version = _probe_prefix([*prefix, "--version"], timeout=probe_timeout)
            if ok:
                return (prefix, version)
        executable = resolve_path_executable(executable_name, project_root)
        if executable is None:
            return None
        prefix = [os.fspath(executable)]
        ok, version = _probe_prefix([*prefix, "--version"], timeout=probe_timeout)
        if ok:
            return (prefix, version)
        return None
    except Exception:
        return None
