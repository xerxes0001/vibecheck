"""Process-boundary tests for the bounded runner protocol."""

from __future__ import annotations

import os
import sys
import threading
import time
from pathlib import Path

from vibecheck.models import Finding, ScannerState
from vibecheck.runners.base import ToolResult, run_tool

SECRET = "AKIA" + "1234567890" + "B3VCAB"


def write_child(tmp_path: Path, name: str, body: str) -> Path:
    path = tmp_path / name
    path.write_text(body, encoding="utf-8")
    return path


def run_child(tmp_path, body, **kwargs):
    child = write_child(tmp_path, "child.py", body)
    defaults = {
        "cwd": tmp_path,
        "timeout": 5.0,
        "max_output_bytes": 1024 * 1024,
        "deadline_monotonic": None,
    }
    defaults.update(kwargs)
    return run_tool([sys.executable, str(child)], **defaults)


def test_missing_executable_returns_missing():
    result = run_tool(
        ["vibecheck-no-such-binary-xyz", "--version"],
        cwd=Path("."),
        timeout=1.0,
        max_output_bytes=1024,
        deadline_monotonic=None,
    )

    assert result.status is ScannerState.MISSING
    assert result.findings == ()
    assert "not installed" in result.reason


def test_exit_zero_parses_output(tmp_path):
    def parser(data: bytes, root: Path) -> list[Finding]:
        line = data.decode("utf-8").strip()
        return [Finding(tool="test", rule="R1", canonical_rule_id="test.R1", file="a.py", line=1, snippet=line)]

    result = run_child(
        tmp_path,
        "print('hello')",
        parser=parser,
    )

    assert result.status is ScannerState.RAN
    assert result.returncode == 0
    assert len(result.findings) == 1
    assert result.findings[0].snippet == "hello"


def test_exit_one_is_accepted_for_scanners(tmp_path):
    result = run_child(tmp_path, "import sys; print('[]'); sys.exit(1)", parser=lambda data, root: [])

    assert result.status is ScannerState.RAN
    assert result.returncode == 1


def test_other_exit_codes_fail_without_leaking_output(tmp_path):
    body = f"import sys; sys.stderr.write({SECRET!r}); sys.exit(3)"
    result = run_child(tmp_path, body, parser=lambda data, root: [])

    assert result.status is ScannerState.FAILED
    assert result.returncode == 3
    assert SECRET not in result.reason


def test_timeout_kills_the_child_process(tmp_path):
    pid_file = tmp_path / "pid.txt"
    body = (
        "import os, pathlib, time\n"
        f"pathlib.Path({str(pid_file)!r}).write_text(str(os.getpid()))\n"
        "time.sleep(30)\n"
    )
    started = time.monotonic()
    result = run_child(tmp_path, body, timeout=0.15)
    elapsed = time.monotonic() - started

    assert result.status is ScannerState.TIMED_OUT
    assert elapsed < 5
    pid = int(pid_file.read_text())
    for _ in range(50):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.02)
    else:
        raise AssertionError("timed-out child is still alive")


def test_output_over_the_cap_is_truncated_and_failed(tmp_path):
    result = run_child(
        tmp_path,
        "import sys; sys.stdout.write('x' * 100000)",
        max_output_bytes=128,
    )

    assert result.status is ScannerState.FAILED
    assert result.output_truncated is True
    assert len(result.reason) < 300


def test_parser_receives_non_utf8_bytes_without_crashing(tmp_path):
    child = write_child(tmp_path, "bytes.py", "import sys; sys.stdout.buffer.write(b'bad\\xffbytes')")

    def parser(data: bytes, root: Path) -> list[Finding]:
        return [
            Finding(
                tool="test",
                rule="R1",
                canonical_rule_id="test.R1",
                file="a.py",
                line=1,
                snippet=data.decode("utf-8", errors="replace"),
            )
        ]

    result = run_tool(
        [sys.executable, str(child)],
        cwd=tmp_path,
        timeout=5.0,
        max_output_bytes=1024,
        deadline_monotonic=None,
        parser=parser,
    )

    assert result.status is ScannerState.RAN
    assert len(result.findings) == 1
    assert "\ufffd" in result.findings[0].snippet


def test_parser_exception_becomes_generic_failure(tmp_path):
    def parser(data: bytes, root: Path) -> list[Finding]:
        raise ValueError("boom " + SECRET)

    result = run_child(tmp_path, "print('{}')", parser=parser)

    assert result.status is ScannerState.FAILED
    assert SECRET not in result.reason
    assert "parsed" in result.reason or "parse" in result.reason


def test_parser_finding_with_outside_path_is_rejected(tmp_path):
    def parser(data: bytes, root: Path) -> list[Finding]:
        return [Finding(tool="test", rule="R1", file="../outside.py", line=1)]

    result = run_child(tmp_path, "print('{}')", parser=parser)

    assert result.status is ScannerState.FAILED


def test_parser_findings_are_redacted_before_return(tmp_path):
    def parser(data: bytes, root: Path) -> list[Finding]:
        return [
            Finding(
                tool="test",
                rule="R1",
                canonical_rule_id="test.R1",
                file="a.py",
                line=1,
                snippet=SECRET,
                plain_explanation="value " + SECRET,
            )
        ]

    result = run_child(tmp_path, "print('{}')", parser=parser)

    assert result.status is ScannerState.RAN
    assert SECRET not in result.findings[0].snippet
    assert SECRET not in result.findings[0].plain_explanation


def test_cancellation_stops_the_child(tmp_path):
    pid_file = tmp_path / "pid.txt"
    body = (
        "import os, pathlib, time\n"
        f"pathlib.Path({str(pid_file)!r}).write_text(str(os.getpid()))\n"
        "time.sleep(30)\n"
    )
    cancel = threading.Event()

    def cancel_once_started() -> None:
        deadline = time.monotonic() + 5.0
        while not pid_file.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        cancel.set()

    threading.Thread(target=cancel_once_started, daemon=True).start()

    result = run_child(tmp_path, body, timeout=10.0, cancel_event=cancel)

    assert result.status in {ScannerState.TIMED_OUT, ScannerState.FAILED}
    pid = int(pid_file.read_text())
    for _ in range(50):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.02)
    else:
        raise AssertionError("cancelled child is still alive")


def test_deadline_shorter_than_timeout_times_out(tmp_path):
    started = time.monotonic()
    result = run_child(
        tmp_path,
        "import time; time.sleep(30)",
        timeout=20.0,
        deadline_monotonic=time.monotonic() + 0.15,
    )

    assert result.status is ScannerState.TIMED_OUT
    assert time.monotonic() - started < 5


def test_tool_result_is_frozen_and_carries_measurements():
    result = ToolResult(status=ScannerState.RAN, duration_ms=12)

    assert result.findings == ()
    assert result.output_truncated is False
    import dataclasses

    try:
        result.status = ScannerState.FAILED
    except dataclasses.FrozenInstanceError:
        pass
    else:
        raise AssertionError("ToolResult must be immutable")


def test_allowed_paths_rejects_outside_snapshot_findings(tmp_path):
    def parser(data: bytes, root: Path) -> list[Finding]:
        return [Finding(tool="test", rule="R1", file="other.py", line=1)]

    result = run_child(
        tmp_path,
        "print('{}')",
        parser=parser,
        allowed_paths=frozenset({"a.py"}),
    )

    assert result.status is ScannerState.FAILED


def test_allowed_paths_rejects_findings_without_a_file(tmp_path):
    def parser(data: bytes, root: Path) -> list[Finding]:
        return [Finding(tool="test", rule="R1", file=None, line=1)]

    result = run_child(
        tmp_path,
        "print('{}')",
        parser=parser,
        allowed_paths=frozenset({"a.py"}),
    )

    assert result.status is ScannerState.FAILED
