"""CORE-safe tests for the Ruff runner and runner registry."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from vibecheck import proc
from vibecheck.detect import ProjectInfo, detect_project
from vibecheck.models import CheckKind, CheckStatus
from vibecheck.runners import (
    RawFinding,
    RunnerOutcome,
    bandit,
    gitleaks,
    pip_audit,
    ruff,
    run_scanners,
    semgrep,
)
from vibecheck.runners import base as runner_base

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "runners"


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _project(tmp_path: Path) -> ProjectInfo:
    project = tmp_path / "project"
    project.mkdir(parents=True, exist_ok=True)
    return detect_project(project)


def _fixture_text(name: str, project_root: Path) -> str:
    text = (FIXTURES / "ruff" / name).read_text(encoding="utf-8")
    return text.replace("PROJECT_ROOT", str(project_root))


def _result(
    returncode: int = 0,
    stdout: str = "",
    stderr: str = "",
    *,
    timed_out: bool = False,
    truncated: bool = False,
) -> proc.ProcResult:
    return proc.ProcResult(
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
        timed_out=timed_out,
        truncated=truncated,
    )


def _setup_runner(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    exe: Path | None = None,
    version: str | None = "0.17.8",
) -> Path:
    fake_exe = exe or (tmp_path / "tools" / "ruff")
    if exe is None:
        _write(fake_exe, "#!/bin/sh\nexit 0\n")
        fake_exe.chmod(0o755)
    monkeypatch.setattr(
        runner_base,
        "resolve_path_executable",
        lambda name, root: fake_exe,
    )
    monkeypatch.setattr(
        runner_base,
        "probe_version",
        lambda argv, **kwargs: version,
    )
    return fake_exe


def _make_python_project(tmp_path: Path) -> ProjectInfo:
    project_dir = tmp_path / "project"
    _write(
        project_dir / "app.py",
        'import os\nDB_PASSWORD = "vibecheck-demo-password-123"\nprint(activ_users)\n',
    )
    _write(project_dir / "pkg" / "util.py", "import sys\n")
    _write(project_dir / "broken.py", "def broken(:\n    pass\n")
    return detect_project(project_dir)


# ---------------------------------------------------------------------------
# Constants and simple skip paths


def test_ruff_constants_exact() -> None:
    assert ruff.TOOL_ID == "ruff"
    assert ruff.RUFF_SELECT == (
        "F401,F811,F821,F822,F823,F841,F601,F602,F631,F632,F633,F701,F702,F704,F706,F722,F901"
    )
    assert len(ruff.RUFF_RULE_CODES) == 18
    assert ruff.RUFF_RULE_CODES[:-1] == tuple(ruff.RUFF_SELECT.split(","))
    assert ruff.RUFF_RULE_CODES[-1] == "invalid-syntax"
    expected_codes = (
        "F401,F811,F821,F822,F823,F841,F601,F602,F631,F632,F633,F701,F702,F704,F706,F722,F901"
    ).split(",")
    for code in expected_codes:
        assert code in ruff.RUFF_RULE_CODES


def test_ruff_not_applicable_without_python_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _project(tmp_path)
    _write(project.root / "index.js", "console.log('x');\n")

    def fail_resolve(name: str, root: Path) -> None:
        raise AssertionError("resolver must not be called")

    def fail_run(*args: Any, **kwargs: Any) -> proc.ProcResult:
        raise AssertionError("proc.run must not be called")

    monkeypatch.setattr(runner_base, "resolve_path_executable", fail_resolve)
    monkeypatch.setattr(proc, "run", fail_run)

    outcome = ruff.run(project, tmp_path / "sandbox", offline=True)

    assert outcome.tool == "ruff"
    assert outcome.status is CheckStatus.NOT_APPLICABLE
    assert outcome.reason_code == "no_python_files"
    assert outcome.raw_findings == []
    assert not (tmp_path / "sandbox").exists()


def test_ruff_missing_tool_skipped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = _make_python_project(tmp_path)

    monkeypatch.setattr(runner_base, "resolve_path_executable", lambda name, root: None)
    monkeypatch.setattr(
        runner_base,
        "probe_version",
        lambda argv, **kwargs: (_ for _ in ()).throw(AssertionError("no probe")),
    )
    monkeypatch.setattr(
        proc,
        "run",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("no spawn")),
    )

    outcome = ruff.run(project, tmp_path / "sandbox", offline=False)
    assert outcome.status is CheckStatus.SKIPPED
    assert outcome.reason_code == "tool_missing"
    assert outcome.version is None


def test_ruff_project_local_tool_skipped_without_spawn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_python_project(tmp_path)
    local_bin = project.root / "bin"
    _write(local_bin / "ruff", "#!/bin/sh\nexit 0\n")
    (local_bin / "ruff").chmod(0o755)
    monkeypatch.setenv("PATH", str(local_bin))
    monkeypatch.setattr(
        proc,
        "run",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("no spawn")),
    )

    outcome = ruff.run(project, tmp_path / "sandbox", offline=False)
    assert outcome.status is CheckStatus.SKIPPED
    assert outcome.reason_code == "tool_missing"


# ---------------------------------------------------------------------------
# Exact command, request and parsing


def test_ruff_runs_isolated_exact_command_and_parses_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_python_project(tmp_path)
    sandbox = tmp_path / "sandbox"
    fake_exe = _setup_runner(tmp_path, monkeypatch)
    calls: list[dict[str, Any]] = []
    payload = _fixture_text("findings.json", project.root)

    def fake_run(argv: list[str], **kwargs: Any) -> proc.ProcResult:
        calls.append({"argv": list(argv), **kwargs})
        return _result(1, payload, "RAW_STDERR_CANARY")

    monkeypatch.setattr(proc, "run", fake_run)
    monkeypatch.setenv("PIP_INDEX_URL", "https://evil.example/simple")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "CANARY_VALUE")

    outcome = ruff.run(project, sandbox, offline=True)

    assert outcome.tool == "ruff"
    assert outcome.status is CheckStatus.RAN
    assert outcome.kind is CheckKind.SCANNER
    assert outcome.version == "0.17.8"
    assert outcome.reason_code == ""
    assert outcome.reason == ""
    assert len(calls) == 1
    call = calls[0]
    assert call["argv"] == [
        str(fake_exe),
        "check",
        "--isolated",
        "--no-cache",
        "--cache-dir",
        str(sandbox / "ruff-cache"),
        "--no-respect-gitignore",
        "--select",
        ruff.RUFF_SELECT,
        "--output-format",
        "json",
        "--",
        str(project.root),
    ]
    assert Path(call["cwd"]) == sandbox
    assert call["timeout"] == 60
    env = call["env"]
    assert env["HOME"] == str(sandbox / "home")
    assert env["TMPDIR"] == str(sandbox / "tmp")
    assert env["NO_COLOR"] == "1"
    assert env["PYTHONIOENCODING"] == "utf-8"
    assert "PIP_INDEX_URL" not in env
    assert "AWS_SECRET_ACCESS_KEY" not in env

    assert [(f.rule, f.file, f.line, f.end_line) for f in outcome.raw_findings] == [
        ("ruff/F821", "app.py", 3, 3),
        ("ruff/F401", "pkg/util.py", 1, 1),
        ("ruff/invalid-syntax", "broken.py", 2, None),
    ]
    for finding in outcome.raw_findings:
        assert finding.tool == "ruff"
        assert finding.snippet
    assert outcome.raw_findings[0].snippet == "print(activ_users)"
    assert outcome.raw_findings[1].snippet == "import sys"
    assert outcome.raw_findings[2].snippet == "pass"
    dumped = repr(outcome)
    for canary in (
        "RAW_MESSAGE_CANARY",
        "RAW_FIX_CANARY",
        "RAW_FIX_CONTENT_CANARY",
        "RAW_STDERR_CANARY",
        "docs.astral.sh",
    ):
        assert canary not in dumped


def test_ruff_clean_exit_zero_and_one_are_ran(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_python_project(tmp_path)
    sandbox = tmp_path / "sandbox"
    _setup_runner(tmp_path, monkeypatch)
    monkeypatch.setattr(proc, "run", lambda argv, **kwargs: _result(0, "[]"))

    outcome = ruff.run(project, sandbox, offline=False)
    assert outcome.status is CheckStatus.RAN
    assert outcome.raw_findings == []

    monkeypatch.setattr(proc, "run", lambda argv, **kwargs: _result(1, "[]"))
    outcome = ruff.run(project, sandbox, offline=False)
    assert outcome.status is CheckStatus.RAN
    assert outcome.raw_findings == []


def test_ruff_snippet_is_masked_secret(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _write(
        tmp_path / "project" / "app.py",
        'x = 1\nDB_PASSWORD = "vibecheck-demo-password-123"\n',
    )
    project = detect_project(tmp_path / "project")
    sandbox = tmp_path / "sandbox"
    _setup_runner(tmp_path, monkeypatch)
    payload = json.dumps(
        [
            {
                "code": "F841",
                "filename": str(project.root / "app.py"),
                "location": {"row": 2, "column": 1},
                "end_location": {"row": 2, "column": 40},
            }
        ]
    )
    monkeypatch.setattr(proc, "run", lambda argv, **kwargs: _result(1, payload))

    outcome = ruff.run(project, sandbox, offline=False)

    assert outcome.status is CheckStatus.RAN
    assert len(outcome.raw_findings) == 1
    snippet = outcome.raw_findings[0].snippet
    assert "vibecheck-demo-password-123" not in snippet
    assert "[REDACTED]" in snippet


@pytest.mark.parametrize(
    "entry",
    [
        "not-a-dict",
        {"code": "", "filename": "PROJECT_ROOT/app.py", "location": {"row": 1}},
        {"code": "F401/F401", "filename": "PROJECT_ROOT/app.py", "location": {"row": 1}},
        {"code": "F401", "filename": "/etc/passwd", "location": {"row": 1}},
        {"code": "F401", "filename": "PROJECT_ROOT/../out.py", "location": {"row": 1}},
        {"code": "F401", "filename": "PROJECT_ROOT/app.py", "location": {"row": 0}},
        {"code": "F401", "filename": "PROJECT_ROOT/app.py", "location": {"row": True}},
        {"code": "F401", "filename": "PROJECT_ROOT/app.py", "location": []},
        {"code": 401, "filename": "PROJECT_ROOT/app.py", "location": {"row": 1}},
    ],
)
def test_ruff_malformed_entry_keeps_valid_and_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, entry: object
) -> None:
    project = _make_python_project(tmp_path)
    sandbox = tmp_path / "sandbox"
    _setup_runner(tmp_path, monkeypatch)
    valid = {
        "code": "F821",
        "filename": str(project.root / "app.py"),
        "location": {"row": 3, "column": 1},
        "end_location": {"row": 3, "column": 2},
    }
    if isinstance(entry, dict):
        entry = json.loads(json.dumps(entry).replace("PROJECT_ROOT", str(project.root)))
    payload = json.dumps([valid, entry])
    monkeypatch.setattr(proc, "run", lambda argv, **kwargs: _result(1, payload))

    outcome = ruff.run(project, sandbox, offline=False)

    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "malformed_output"
    assert [f.rule for f in outcome.raw_findings] == ["ruff/F821"]
    assert "RAW" not in outcome.reason


@pytest.mark.parametrize(
    ("returncode", "stdout", "reason_code"),
    [
        (1, "", "invalid_output"),
        (1, "not json", "invalid_output"),
        (0, "{}", "invalid_output"),
        (0, '"string"', "invalid_output"),
        (1, "null", "invalid_output"),
        (0, "[] trailing", "invalid_output"),
    ],
)
def test_ruff_invalid_json_never_clean(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    returncode: int,
    stdout: str,
    reason_code: str,
) -> None:
    project = _make_python_project(tmp_path)
    _setup_runner(tmp_path, monkeypatch)
    monkeypatch.setattr(proc, "run", lambda argv, **kwargs: _result(returncode, stdout))

    outcome = ruff.run(project, tmp_path / "sandbox", offline=False)

    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == reason_code
    assert outcome.raw_findings == []


def test_ruff_unexpected_exit_timeout_and_truncation_preserve_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_python_project(tmp_path)
    sandbox = tmp_path / "sandbox"
    _setup_runner(tmp_path, monkeypatch)
    payload = _fixture_text("findings.json", project.root)

    monkeypatch.setattr(proc, "run", lambda argv, **kwargs: _result(2, payload))
    outcome = ruff.run(project, sandbox, offline=False)
    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "unexpected_exit"
    assert len(outcome.raw_findings) == 3

    monkeypatch.setattr(
        proc,
        "run",
        lambda argv, **kwargs: _result(1, payload, timed_out=True),
    )
    outcome = ruff.run(project, sandbox, offline=False)
    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "timeout"
    assert len(outcome.raw_findings) == 3

    monkeypatch.setattr(
        proc,
        "run",
        lambda argv, **kwargs: _result(0, payload, truncated=True),
    )
    outcome = ruff.run(project, sandbox, offline=False)
    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "invalid_output"
    assert len(outcome.raw_findings) == 3


def test_ruff_unexpected_exit_with_invalid_json_is_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_python_project(tmp_path)
    _setup_runner(tmp_path, monkeypatch)
    monkeypatch.setattr(proc, "run", lambda argv, **kwargs: _result(3, "broken"))

    outcome = ruff.run(project, tmp_path / "sandbox", offline=False)

    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "unexpected_exit"
    assert outcome.raw_findings == []


@pytest.mark.parametrize("exc", [OSError("spawn failed"), ValueError("bad"), RuntimeError("boom")])
def test_ruff_proc_exception_is_failed_without_leaking(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exc: Exception
) -> None:
    project = _make_python_project(tmp_path)
    _setup_runner(tmp_path, monkeypatch)

    def fake_run(argv: list[str], **kwargs: Any) -> proc.ProcResult:
        raise exc

    monkeypatch.setattr(proc, "run", fake_run)

    outcome = ruff.run(project, tmp_path / "sandbox", offline=False)

    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "tool_error"
    assert outcome.version == "0.17.8"
    assert outcome.raw_findings == []
    assert str(exc) not in outcome.reason


def test_ruff_version_probe_failure_is_none_not_fatal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_python_project(tmp_path)
    _setup_runner(tmp_path, monkeypatch, version=None)
    monkeypatch.setattr(proc, "run", lambda argv, **kwargs: _result(1, "[]"))

    outcome = ruff.run(project, tmp_path / "sandbox", offline=False)

    assert outcome.status is CheckStatus.RAN
    assert outcome.version is None


# ---------------------------------------------------------------------------
# Registry


def _outcome(tool: str) -> RunnerOutcome:
    return RunnerOutcome(tool=tool, status=CheckStatus.RAN)


def test_run_scanners_order_offline_and_exports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _project(tmp_path)
    sandbox = tmp_path / "sandbox"
    calls: list[tuple[str, bool]] = []

    def fake_ruff(project: ProjectInfo, sandbox: Path, *, offline: bool) -> RunnerOutcome:
        calls.append(("ruff", offline))
        return _outcome("ruff")

    def fake_bandit(project: ProjectInfo, sandbox: Path, *, offline: bool) -> RunnerOutcome:
        calls.append(("bandit", offline))
        return _outcome("bandit")

    def fake_pip_audit(project: ProjectInfo, sandbox: Path, *, offline: bool) -> RunnerOutcome:
        calls.append(("pip-audit", offline))
        return _outcome("pip-audit")

    def fake_semgrep(project: ProjectInfo, sandbox: Path, *, offline: bool) -> RunnerOutcome:
        calls.append(("semgrep", offline))
        return _outcome("semgrep")

    def fake_gitleaks(project: ProjectInfo, sandbox: Path, *, offline: bool) -> RunnerOutcome:
        calls.append(("gitleaks", offline))
        return _outcome("gitleaks")

    monkeypatch.setattr(ruff, "run", fake_ruff)
    monkeypatch.setattr(bandit, "run", fake_bandit)
    monkeypatch.setattr(pip_audit, "run", fake_pip_audit)
    monkeypatch.setattr(semgrep, "run", fake_semgrep)
    monkeypatch.setattr(gitleaks, "run", fake_gitleaks)

    outcomes = run_scanners(project, sandbox, offline=True)

    assert calls == [
        ("ruff", True),
        ("bandit", True),
        ("pip-audit", True),
        ("semgrep", True),
        ("gitleaks", True),
    ]
    assert [outcome.tool for outcome in outcomes] == [
        "ruff",
        "bandit",
        "pip-audit",
        "semgrep",
        "gitleaks",
    ]
    assert RawFinding.__module__ == "vibecheck.runners.base"
    assert RunnerOutcome is runner_base.RunnerOutcome


def test_run_scanners_contains_runner_exceptions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _project(tmp_path)
    sandbox = tmp_path / "sandbox"

    def exploding_ruff(project: ProjectInfo, sandbox: Path, *, offline: bool) -> RunnerOutcome:
        raise RuntimeError("RAW_CANARY runner exploded")

    def fake_bandit(project: ProjectInfo, sandbox: Path, *, offline: bool) -> RunnerOutcome:
        return _outcome("bandit")

    def fake_pip_audit(project: ProjectInfo, sandbox: Path, *, offline: bool) -> RunnerOutcome:
        return _outcome("pip-audit")

    def fake_semgrep(project: ProjectInfo, sandbox: Path, *, offline: bool) -> RunnerOutcome:
        return _outcome("semgrep")

    def fake_gitleaks(project: ProjectInfo, sandbox: Path, *, offline: bool) -> RunnerOutcome:
        return _outcome("gitleaks")

    monkeypatch.setattr(ruff, "run", exploding_ruff)
    monkeypatch.setattr(bandit, "run", fake_bandit)
    monkeypatch.setattr(pip_audit, "run", fake_pip_audit)
    monkeypatch.setattr(semgrep, "run", fake_semgrep)
    monkeypatch.setattr(gitleaks, "run", fake_gitleaks)

    outcomes = run_scanners(project, sandbox, offline=False)

    assert [outcome.tool for outcome in outcomes] == [
        "ruff",
        "bandit",
        "pip-audit",
        "semgrep",
        "gitleaks",
    ]
    assert outcomes[0].status is CheckStatus.FAILED
    assert outcomes[0].reason_code == "runner_error"
    assert "RAW_CANARY" not in outcomes[0].reason
    for outcome in outcomes[1:]:
        assert outcome.status is CheckStatus.RAN


def test_run_scanners_rejects_wrong_return_type(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _project(tmp_path)
    sandbox = tmp_path / "sandbox"

    monkeypatch.setattr(ruff, "run", lambda project, sandbox, *, offline: "not an outcome")
    monkeypatch.setattr(bandit, "run", lambda project, sandbox, *, offline: _outcome("bandit"))
    monkeypatch.setattr(
        pip_audit, "run", lambda project, sandbox, *, offline: _outcome("pip-audit")
    )
    monkeypatch.setattr(semgrep, "run", lambda project, sandbox, *, offline: _outcome("semgrep"))
    monkeypatch.setattr(gitleaks, "run", lambda project, sandbox, *, offline: _outcome("gitleaks"))

    outcomes = run_scanners(project, sandbox, offline=False)

    assert outcomes[0].status is CheckStatus.FAILED
    assert outcomes[0].reason_code == "runner_error"
    for outcome in outcomes[1:]:
        assert outcome.status is CheckStatus.RAN
