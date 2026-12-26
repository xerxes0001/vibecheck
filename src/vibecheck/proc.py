"""Safe argv-only subprocess execution for VibeCheck.

No shell is ever used, executables are resolved to validated absolute regular
files, Windows ``.cmd``/``.bat`` shims are refused, environments are scrubbed
by default, output is captured with bounded memory, and timeouts kill the
whole process tree. Captured output is returned to the caller as-is (decoded
UTF-8 with replacement) and is never logged here.

Working-directory allowlist: ``cwd=None`` runs the child in a fresh, empty,
trusted temporary directory created and cleaned up inside :func:`run` (never
the caller's current directory). An explicit ``cwd`` must be an absolute path
to an existing directory; relative or non-string values are rejected with
``ValueError`` and missing, non-directory or unresolvable (for example
symlink-loop) paths raise ``FileNotFoundError``.

``scrubbed_env`` keeps only a minimal allowlist (PATH, PATHEXT, SYSTEMROOT,
WINDIR, HOME, USERPROFILE, LANG, LC_ALL, PYTHONIOENCODING, TEMP, TMP, TMPDIR).
It never forwards arbitrary variables such as PIP_*, GITLEAKS_*, SEMGREP_*,
NODE_OPTIONS, NPM_CONFIG_* or PYTHONPATH. Callers running scanners must pass
``env=`` (usually derived from ``scrubbed_env(extra)``) to point HOME, TEMP,
TMP and cache locations at a sandbox outside the scanned project.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any

_ALLOWED_ENV_VARS: tuple[str, ...] = (
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "WINDIR",
    "HOME",
    "USERPROFILE",
    "LANG",
    "LC_ALL",
    "PYTHONIOENCODING",
    "TEMP",
    "TMP",
    "TMPDIR",
)

_SHIM_SUFFIXES = frozenset({".cmd", ".bat"})
_READ_CHUNK_BYTES = 65_536
_GRACE_SECONDS = 2.0


@dataclass(frozen=True)
class ProcResult:
    """Result of one subprocess invocation."""

    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    truncated: bool = False


def scrubbed_env(extra: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return a minimal environment with an allowlist of safe variables.

    *extra* entries are applied after the allowlist and override or add
    variables (for example sandboxed ``HOME``/``TMP``/cache paths and
    ``NPM_CONFIG_*`` values). Only controlled values should be supplied there.
    """
    env: dict[str, str] = {}
    for key in _ALLOWED_ENV_VARS:
        value = os.environ.get(key)
        if value is not None:
            env[key] = value
    if extra is not None:
        for key, value in extra.items():
            env[str(key)] = str(value)
    return env


def _validate_argv(argv: Sequence[str]) -> list[str]:
    if isinstance(argv, (str, bytes, bytearray)):
        raise ValueError("argv must be a sequence of arguments, not a single string")
    try:
        args = list(argv)
    except TypeError as exc:
        raise ValueError("argv must be a non-empty sequence of strings") from exc
    if not args:
        raise ValueError("argv must not be empty")
    for index, arg in enumerate(args):
        if not isinstance(arg, str):
            raise ValueError(f"argv[{index}] must be a str, got {type(arg).__name__}")
        if index == 0 and not arg:
            raise ValueError("argv[0] (executable) must not be empty")
        if "\x00" in arg:
            raise ValueError(f"argv[{index}] must not contain a NUL byte")
    return args


def _prepare_env(env: Mapping[str, str] | None) -> dict[str, str]:
    if env is None:
        return scrubbed_env()
    prepared: dict[str, str] = {}
    for key, value in env.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise ValueError("environment keys and values must be strings")
        if not key or "=" in key or "\x00" in key or "\x00" in value:
            raise ValueError(f"invalid environment entry for key {key!r}")
        prepared[key] = value
    return prepared


def _env_path(env: Mapping[str, str]) -> str:
    if "PATH" in env:
        return env["PATH"]
    if os.name == "nt":
        for key, value in env.items():
            if key.upper() == "PATH":
                return value
    return ""


def _resolve_executable(executable: str, search_path: str) -> Path:
    candidate = Path(executable)
    if not candidate.is_absolute():
        found = shutil.which(executable, path=search_path)
        if found is None:
            raise FileNotFoundError(f"Executable not found: {executable!r}")
        candidate = Path(os.path.abspath(found))
    if candidate.suffix.lower() in _SHIM_SUFFIXES:
        raise ValueError(
            f"Refusing to execute a Windows command shim ({candidate.suffix}): {candidate}"
        )
    try:
        resolved = candidate.resolve()
    except (OSError, RuntimeError) as exc:
        raise FileNotFoundError(f"Executable could not be resolved: {executable!r}") from exc
    if resolved.suffix.lower() in _SHIM_SUFFIXES:
        raise ValueError(
            f"Refusing to execute a Windows command shim ({resolved.suffix}): "
            f"{candidate} -> {resolved}"
        )
    try:
        exists = resolved.exists()
        is_file = resolved.is_file()
    except (OSError, RuntimeError) as exc:
        raise FileNotFoundError(f"Executable could not be inspected: {executable!r}") from exc
    if not exists:
        raise FileNotFoundError(f"Executable not found: {executable!r}")
    if not is_file:
        raise ValueError(f"Executable is not a regular file: {candidate}")
    return candidate


def _validate_cwd(cwd: Any) -> Path:
    """Validate an explicit *cwd* and return its resolved absolute path.

    Only an absolute path naming an existing directory is accepted. Relative,
    non-string or empty values raise ``ValueError``; missing, non-directory or
    unresolvable paths (including symlink loops) raise ``FileNotFoundError``.
    """
    try:
        raw = os.fspath(cwd)
    except TypeError as exc:
        raise ValueError("cwd must be an absolute path to an existing directory") from exc
    if not isinstance(raw, str) or not raw:
        raise ValueError("cwd must be an absolute path to an existing directory")
    candidate = Path(raw)
    if not candidate.is_absolute():
        raise ValueError(f"cwd must be an absolute path: {raw!r}")
    try:
        resolved = candidate.resolve()
    except (OSError, RuntimeError) as exc:
        raise FileNotFoundError(f"Working directory could not be resolved: {raw!r}") from exc
    try:
        is_dir = resolved.is_dir()
    except (OSError, RuntimeError) as exc:
        raise FileNotFoundError(f"Working directory could not be inspected: {raw!r}") from exc
    if not is_dir:
        raise FileNotFoundError(f"Working directory does not exist or is not a directory: {raw!r}")
    return resolved


class _StreamCapture:
    """Thread-safe bounded byte capture for one output stream."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.chunks: list[bytes] = []
        self.size = 0
        self.truncated = False
        self._lock = threading.Lock()

    def feed(self, chunk: bytes) -> None:
        with self._lock:
            room = self.limit - self.size
            if room > 0:
                kept = chunk[:room]
                if kept:
                    self.chunks.append(kept)
                    self.size += len(kept)
                if len(kept) < len(chunk):
                    self.truncated = True
            else:
                self.truncated = True

    def mark_truncated(self) -> None:
        with self._lock:
            self.truncated = True

    def snapshot(self) -> tuple[str, bool]:
        with self._lock:
            raw = b"".join(self.chunks)
            truncated = self.truncated
        return raw.decode("utf-8", errors="replace"), truncated


def _pump(pipe: IO[bytes] | None, capture: _StreamCapture) -> None:
    if pipe is None:
        return
    try:
        while True:
            chunk = pipe.read(_READ_CHUNK_BYTES)
            if not chunk:
                break
            capture.feed(chunk)
    except (OSError, ValueError):
        pass
    finally:
        with contextlib.suppress(OSError, ValueError):
            pipe.close()


def _kill_process_tree(proc: subprocess.Popen[bytes]) -> None:
    if os.name == "nt":
        taskkill = "taskkill"
        system_root = os.environ.get("SystemRoot")
        if system_root:
            candidate = os.path.join(system_root, "System32", "taskkill.exe")
            if os.path.isfile(candidate):
                taskkill = candidate
        creationflags = int(getattr(subprocess, "CREATE_NO_WINDOW", 0))
        try:
            subprocess.run(
                [taskkill, "/F", "/T", "/PID", str(proc.pid)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                shell=False,
                check=False,
                timeout=5,
                creationflags=creationflags,
            )
        except (OSError, subprocess.SubprocessError):
            pass
        with contextlib.suppress(OSError):
            proc.kill()
        return
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        with contextlib.suppress(OSError):
            proc.kill()


def _reap(proc: subprocess.Popen[bytes]) -> int:
    try:
        return proc.wait(timeout=_GRACE_SECONDS)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(OSError):
            proc.kill()
        try:
            return proc.wait(timeout=_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            return -9


def _stop_readers(
    threads: Sequence[threading.Thread],
    pipes: Sequence[IO[bytes] | None],
    captures: Sequence[_StreamCapture],
) -> None:
    deadline = time.monotonic() + _GRACE_SECONDS
    for thread, capture in zip(threads, captures, strict=True):
        remaining = max(0.0, deadline - time.monotonic())
        thread.join(remaining)
        if thread.is_alive():
            capture.mark_truncated()
    for pipe in pipes:
        if pipe is not None:
            with contextlib.suppress(OSError, ValueError):
                pipe.close()


def run(
    argv: Sequence[str],
    *,
    cwd: str | os.PathLike[str] | None = None,
    timeout: float = 15.0,
    env: Mapping[str, str] | None = None,
    max_output_bytes: int = 20 * 1024 * 1024,
) -> ProcResult:
    """Run *argv* without a shell and return a :class:`ProcResult`.

    ``argv[0]`` may be an absolute path or a bare name resolved with
    ``shutil.which`` against the child PATH; the resolved executable must be
    an existing regular file and neither it nor its resolved target may be a
    ``.cmd``/``.bat`` shim. Missing or unresolvable executables (including
    symlink loops) raise ``FileNotFoundError``; invalid arguments, shims or
    non-file targets raise ``ValueError``; spawn failures propagate as
    ``OSError``. Any exit code is returned normally.

    ``cwd=None`` runs in a fresh, empty temporary directory created for this
    call and removed afterwards, never in the caller's current directory. An
    explicit *cwd* must be an absolute path to an existing directory: relative
    or non-string values raise ``ValueError``; missing, non-directory or
    unresolvable paths (including symlink loops) raise ``FileNotFoundError``.

    When *env* is None the scrubbed environment is used; a supplied mapping is
    used as the complete child environment. Each of stdout and stderr is
    captured up to *max_output_bytes* (bytes beyond the cap are drained and
    discarded, setting ``truncated=True``); memory stays bounded. On timeout
    the process tree is killed and ``timed_out=True`` is returned.
    """
    args = _validate_argv(argv)
    if not isinstance(max_output_bytes, int) or max_output_bytes < 0:
        raise ValueError("max_output_bytes must be a non-negative integer")
    if not (timeout >= 0):
        raise ValueError("timeout must be a non-negative number")
    final_env = _prepare_env(env)
    executable = _resolve_executable(args[0], _env_path(final_env))
    resolved_argv = [os.fspath(executable), *args[1:]]

    if cwd is None:
        with tempfile.TemporaryDirectory(prefix="vibecheck-proc-") as neutral_cwd:
            return _run_process(
                resolved_argv,
                env=final_env,
                cwd=neutral_cwd,
                timeout=timeout,
                max_output_bytes=max_output_bytes,
            )
    workdir = _validate_cwd(cwd)
    return _run_process(
        resolved_argv,
        env=final_env,
        cwd=os.fspath(workdir),
        timeout=timeout,
        max_output_bytes=max_output_bytes,
    )


def _run_process(
    resolved_argv: Sequence[str],
    *,
    env: Mapping[str, str],
    cwd: str,
    timeout: float,
    max_output_bytes: int,
) -> ProcResult:
    popen_kwargs: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "shell": False,
        "env": env,
        "cwd": cwd,
        "bufsize": 0,
    }
    if os.name == "nt":
        popen_kwargs["creationflags"] = int(getattr(subprocess, "CREATE_NO_WINDOW", 0))
    else:
        popen_kwargs["start_new_session"] = True

    proc = subprocess.Popen(resolved_argv, **popen_kwargs)
    stdout_cap = _StreamCapture(max_output_bytes)
    stderr_cap = _StreamCapture(max_output_bytes)
    threads = [
        threading.Thread(target=_pump, args=(proc.stdout, stdout_cap), daemon=True),
        threading.Thread(target=_pump, args=(proc.stderr, stderr_cap), daemon=True),
    ]
    for thread in threads:
        thread.start()

    timed_out = False
    try:
        try:
            returncode = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_process_tree(proc)
            returncode = _reap(proc)
    except BaseException:
        _kill_process_tree(proc)
        _reap(proc)
        _stop_readers(threads, [proc.stdout, proc.stderr], [stdout_cap, stderr_cap])
        raise

    _stop_readers(threads, [proc.stdout, proc.stderr], [stdout_cap, stderr_cap])
    stdout, stdout_truncated = stdout_cap.snapshot()
    stderr, stderr_truncated = stderr_cap.snapshot()
    return ProcResult(
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
        timed_out=timed_out,
        truncated=stdout_truncated or stderr_truncated,
    )
