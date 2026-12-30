"""Bounded subprocess execution for external scanner runners."""

from __future__ import annotations

import contextlib
import os
import signal
import subprocess
import threading
import time
from collections.abc import Mapping, Sequence
from pathlib import Path

from vibecheck.models import ScannerState
from vibecheck.runners._runner_models import (
    _KEEP_ENV,
    _POLL_INTERVAL,
    _READ_CHUNK,
    _TERM_GRACE_SECONDS,
    Parser,
    ToolResult,
)
from vibecheck.runners._runner_output import (
    _failure_reason,
    _validate_finding,
    resolve_binary,
)


def _sanitized_env(extra: Mapping[str, str] | None = None) -> dict[str, str]:
    env: dict[str, str] = {}
    for key in _KEEP_ENV:
        value = os.environ.get(key)
        if value is not None:
            env[key] = value
    env.setdefault("PATH", os.defpath)
    env["NO_COLOR"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    if extra:
        for key, value in extra.items():
            if isinstance(key, str) and isinstance(value, str):
                env[key] = value
    return env


class _BoundedStreamReader(threading.Thread):
    """Read a pipe up to a byte cap, stopping and flagging when exceeded."""

    def __init__(self, stream, limit: int) -> None:
        super().__init__(daemon=True)
        self.stream = stream
        self.limit = max(0, int(limit))
        self.buffer = bytearray()
        self.truncated = False
        self._truncated_event = threading.Event()

    @property
    def data(self) -> bytes:
        return bytes(self.buffer)

    def wait_truncated(self, timeout: float) -> bool:
        return self._truncated_event.wait(timeout)

    def run(self) -> None:
        try:
            while True:
                chunk = self.stream.read(_READ_CHUNK)
                if not chunk:
                    break
                remaining = self.limit - len(self.buffer)
                if len(chunk) > remaining:
                    if remaining > 0:
                        self.buffer.extend(chunk[:remaining])
                    self.truncated = True
                    self._truncated_event.set()
                    break
                self.buffer.extend(chunk)
        except (OSError, ValueError):
            return
        finally:
            with contextlib.suppress(OSError, ValueError):
                self.stream.close()


def _terminate_process(process: subprocess.Popen[bytes]) -> None:
    """Terminate the scanner's process group, then kill it if it lingers."""
    with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGTERM)
        else:
            process.terminate()
    timed_out = False
    try:
        process.wait(timeout=_TERM_GRACE_SECONDS)
    except subprocess.TimeoutExpired:
        timed_out = True
    if not timed_out:
        return
    with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGKILL)
        else:
            process.kill()
    with contextlib.suppress(subprocess.TimeoutExpired):
        process.wait(timeout=2.0)



def run_tool(
    command: Sequence[str],
    *,
    cwd: Path,
    timeout: float,
    max_output_bytes: int,
    deadline_monotonic: float | None,
    parser: Parser | None = None,
    ok_codes: tuple[int, ...] = (0, 1),
    cancel_event: threading.Event | None = None,
    allowed_paths: frozenset[str] | None = None,
    env: Mapping[str, str] | None = None,
) -> ToolResult:
    """Run *command* in its own process group with strict limits."""
    started = time.monotonic()
    if not command:
        return ToolResult(status=ScannerState.FAILED, reason="empty command")

    binary = resolve_binary(str(command[0]))
    if binary is None:
        return ToolResult(
            status=ScannerState.MISSING,
            reason=f"{Path(str(command[0])).name} is not installed",
        )

    timeout_limit = float(timeout)
    if deadline_monotonic is not None:
        remaining = deadline_monotonic - time.monotonic()
        if remaining <= 0:
            return ToolResult(status=ScannerState.TIMED_OUT, reason="scanner timed out")
        timeout_limit = min(timeout_limit, remaining)
    if timeout_limit <= 0:
        return ToolResult(status=ScannerState.TIMED_OUT, reason="scanner timed out")

    argv = [binary, *[str(item) for item in command[1:]]]
    popen_kwargs: dict[str, object] = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "stdin": subprocess.DEVNULL,
        "cwd": str(cwd),
        "env": _sanitized_env(env),
        "shell": False,
    }
    if os.name == "posix":
        popen_kwargs["start_new_session"] = True
    try:
        process = subprocess.Popen(  # type: ignore[arg-type]
            argv, **popen_kwargs
        )
    except FileNotFoundError:
        return ToolResult(
            status=ScannerState.MISSING,
            reason=f"{Path(str(command[0])).name} is not installed",
        )
    except OSError:
        return ToolResult(status=ScannerState.FAILED, reason="scanner could not be started")

    out_reader = _BoundedStreamReader(process.stdout, max_output_bytes)
    err_reader = _BoundedStreamReader(process.stderr, max_output_bytes)
    out_reader.start()
    err_reader.start()

    deadline = started + timeout_limit
    timed_out = False
    cancelled = False
    truncated = False
    while process.poll() is None:
        if cancel_event is not None and cancel_event.is_set():
            cancelled = True
            _terminate_process(process)
            break
        if time.monotonic() >= deadline:
            timed_out = True
            _terminate_process(process)
            break
        if out_reader.truncated or err_reader.truncated:
            truncated = True
            _terminate_process(process)
            break
        time.sleep(_POLL_INTERVAL)

    if not timed_out and not cancelled and (out_reader.truncated or err_reader.truncated):
        truncated = True
        _terminate_process(process)

    if process.poll() is None:
        _terminate_process(process)
    try:
        process.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        _terminate_process(process)
    out_reader.join(timeout=2.0)
    err_reader.join(timeout=2.0)

    duration_ms = int((time.monotonic() - started) * 1000)
    truncated = truncated or out_reader.truncated or err_reader.truncated
    if truncated:
        return ToolResult(
            status=ScannerState.FAILED,
            reason="scanner output exceeded the size limit",
            returncode=process.returncode,
            duration_ms=duration_ms,
            output_truncated=True,
        )
    if cancelled:
        return ToolResult(
            status=ScannerState.TIMED_OUT,
            reason="scanner cancelled",
            returncode=process.returncode,
            duration_ms=duration_ms,
        )
    if timed_out:
        return ToolResult(
            status=ScannerState.TIMED_OUT,
            reason="scanner timed out",
            returncode=process.returncode,
            duration_ms=duration_ms,
        )
    if process.returncode not in ok_codes:
        return ToolResult(
            status=ScannerState.FAILED,
            reason=_failure_reason(err_reader.data, process.returncode or 0),
            returncode=process.returncode,
            duration_ms=duration_ms,
        )
    if parser is None:
        return ToolResult(
            status=ScannerState.RAN,
            returncode=process.returncode,
            duration_ms=duration_ms,
        )
    try:
        parsed = parser(out_reader.data, Path(cwd))
        findings = tuple(
            _validate_finding(item, allowed_paths) for item in parsed
        )
    except Exception:  # noqa: BLE001 - scanner output is untrusted
        return ToolResult(
            status=ScannerState.FAILED,
            reason="scanner output could not be parsed",
            returncode=process.returncode,
            duration_ms=duration_ms,
        )
    return ToolResult(
        status=ScannerState.RAN,
        findings=findings,
        returncode=process.returncode,
        duration_ms=duration_ms,
    )


