"""CORE-safe tests for the Gitleaks runner plus an optional live scanner test."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from typing import Any

import pytest
from tests.helpers import (
    FAKE_AWS_KEY,
    FAKE_DB_PASSWORD,
    VENV_BIN,
    require_tool,
    tree_digest,
)

from vibecheck import proc, staging
from vibecheck.detect import ProjectInfo, detect_project
from vibecheck.models import CheckStatus
from vibecheck.runners import base as runner_base
from vibecheck.runners import gitleaks


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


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


def _make_project(tmp_path: Path) -> ProjectInfo:
    project_dir = tmp_path.resolve() / "project"
    _write(
        project_dir / "app.py",
        f'AWS_KEY = "{FAKE_AWS_KEY}"\nDB_PASSWORD = "{FAKE_DB_PASSWORD}"\nprint("ok")\n',
    )
    _write(project_dir / "pkg" / "util.js", "const value = 1;\n")
    _write(project_dir / ".gitleaks.toml", "[[rules]]\nid = 'hostile'\n")
    _write(project_dir / ".gitleaksignore", "app.py\n")
    return detect_project(project_dir)


def _setup_runner(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    version: str | None = "8.30.1",
    probe_calls: list[list[str]] | None = None,
) -> Path:
    fake_exe = tmp_path.resolve() / "tools" / "gitleaks"
    _write(fake_exe, "#!/bin/sh\nexit 0\n")
    fake_exe.chmod(0o755)

    def fake_resolve(name: str, root: Path) -> Path:
        assert name == "gitleaks"
        assert root == (tmp_path.resolve() / "project")
        return fake_exe

    def fake_probe(argv: list[str], **kwargs: Any) -> str | None:
        if probe_calls is not None:
            probe_calls.append(list(argv))
        return version

    monkeypatch.setattr(runner_base, "resolve_path_executable", fake_resolve)
    monkeypatch.setattr(runner_base, "probe_version", fake_probe)
    return fake_exe


def _valid_entry(
    stage_root: Path,
    *,
    rule_id: str = "vibecheck-aws-access-token",
    file_value: object = None,
    start_line: int = 1,
    end_line: object = 1,
    include_end: bool = True,
    **overrides: object,
) -> dict[str, object]:
    if file_value is None:
        file_value = str(stage_root / "app.py")
    entry: dict[str, object] = {
        "RuleID": rule_id,
        "Description": "RAW_DESCRIPTION_CANARY",
        "StartLine": start_line,
        "StartColumn": 1,
        "EndColumn": 10,
        "Match": f"RAW_MATCH_CANARY {FAKE_AWS_KEY}",
        "Secret": FAKE_AWS_KEY,
        "File": file_value,
        "SymlinkFile": "",
        "Commit": "RAW_COMMIT_CANARY",
        "Entropy": 4.2,
        "Author": "RAW_AUTHOR_CANARY",
        "Email": "RAW_EMAIL_CANARY",
        "Date": "RAW_DATE_CANARY",
        "Message": "RAW_MESSAGE_CANARY",
        "Tags": ["RAW_TAG_CANARY"],
        "Fingerprint": "RAW_FINGERPRINT_CANARY",
    }
    if include_end:
        entry["EndLine"] = end_line
    entry.update(overrides)
    return entry


def _install_run(
    monkeypatch: pytest.MonkeyPatch,
    *,
    report: object = None,
    result: proc.ProcResult | None = None,
    captured: list[dict[str, Any]] | None = None,
    before: Any = None,
) -> None:
    def fake_run(argv: list[str], **kwargs: Any) -> proc.ProcResult:
        if captured is not None:
            captured.append({"argv": list(argv), **kwargs})
        if before is not None:
            before(argv, kwargs)
        if report is not None:
            report_path = Path(argv[argv.index("--report-path") + 1])
            text = report if isinstance(report, str) else json.dumps(report)
            report_path.write_text(text, encoding="utf-8")
        return result or _result(0)

    monkeypatch.setattr(proc, "run", fake_run)


def _forbid(*args: Any, **kwargs: Any) -> Any:
    raise AssertionError("must not be called")


# ---------------------------------------------------------------------------
# Constants and simple skip paths


def test_gitleaks_constants_and_bundled_config() -> None:
    assert gitleaks.TOOL_ID == "gitleaks"
    assert gitleaks.GITLEAKS_CONFIG_PATH.is_absolute()
    assert gitleaks.GITLEAKS_CONFIG_PATH.is_file()
    assert gitleaks.GITLEAKS_CONFIG_PATH.as_posix().endswith("src/vibecheck/rules/gitleaks.toml")
    assert gitleaks.GITLEAKS_TIMEOUT_SECONDS == 90.0
    assert gitleaks._REPORT_MAX_BYTES == 20 * 1024 * 1024


def test_gitleaks_missing_tool_skipped_without_sandbox_or_spawn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_project(tmp_path)
    calls: list[tuple[str, Path]] = []

    def fake_resolve(name: str, root: Path) -> None:
        calls.append((name, root))
        return None

    monkeypatch.setattr(runner_base, "resolve_path_executable", fake_resolve)
    monkeypatch.setattr(runner_base, "probe_version", _forbid)
    monkeypatch.setattr(proc, "run", _forbid)
    monkeypatch.setattr(staging, "stage_project", _forbid)
    sandbox = tmp_path.resolve() / "sandbox"

    outcome = gitleaks.run(project, sandbox, offline=False)

    assert calls == [("gitleaks", project.root)]
    assert outcome.tool == "gitleaks"
    assert outcome.status is CheckStatus.SKIPPED
    assert outcome.reason_code == "tool_missing"
    assert "Gitleaks" in outcome.reason
    assert "8.30.1" in outcome.reason
    assert outcome.version is None
    assert outcome.raw_findings == []
    assert not sandbox.exists()


def test_gitleaks_resolver_exception_is_tool_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_project(tmp_path)

    def exploding(name: str, root: Path) -> None:
        raise RuntimeError("RAW_RESOLVER_CANARY")

    monkeypatch.setattr(runner_base, "resolve_path_executable", exploding)
    monkeypatch.setattr(proc, "run", _forbid)
    monkeypatch.setattr(staging, "stage_project", _forbid)
    sandbox = tmp_path.resolve() / "sandbox"

    outcome = gitleaks.run(project, sandbox, offline=False)

    assert outcome.status is CheckStatus.SKIPPED
    assert outcome.reason_code == "tool_missing"
    assert "RAW_RESOLVER_CANARY" not in outcome.reason
    assert outcome.raw_findings == []
    assert not sandbox.exists()


def test_gitleaks_project_local_binary_is_rejected_without_spawn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_project(tmp_path)
    local_bin = project.root / "bin"
    _write(local_bin / "gitleaks", "#!/bin/sh\nexit 0\n")
    (local_bin / "gitleaks").chmod(0o755)
    monkeypatch.setenv("PATH", str(local_bin))
    monkeypatch.setattr(proc, "run", _forbid)
    monkeypatch.setattr(staging, "stage_project", _forbid)
    sandbox = tmp_path.resolve() / "sandbox"

    outcome = gitleaks.run(project, sandbox, offline=False)

    assert outcome.status is CheckStatus.SKIPPED
    assert outcome.reason_code == "tool_missing"
    assert outcome.raw_findings == []
    assert not sandbox.exists()


@pytest.mark.parametrize(
    ("stage_code", "expected_status", "expected_code", "expected_version"),
    [
        ("stage_limit_exceeded", CheckStatus.SKIPPED, "stage_limit_exceeded", None),
        ("stage_unreadable", CheckStatus.FAILED, "stage_error", "8.30.1"),
        ("stage_destination_unsafe", CheckStatus.FAILED, "stage_error", "8.30.1"),
    ],
)
def test_gitleaks_stage_error_mapping_and_cleanup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    stage_code: str,
    expected_status: CheckStatus,
    expected_code: str,
    expected_version: str | None,
) -> None:
    project = _make_project(tmp_path)
    _setup_runner(tmp_path, monkeypatch)
    sandbox = tmp_path.resolve() / "sandbox"

    def fail_stage(root: Path, destination: Path) -> None:
        destination.mkdir(parents=True, exist_ok=True)
        (destination / "partial.txt").write_text("partial\n", encoding="utf-8")
        raise staging.StageError(stage_code, "RAW_STAGE_CANARY")

    monkeypatch.setattr(staging, "stage_project", fail_stage)
    monkeypatch.setattr(proc, "run", _forbid)

    outcome = gitleaks.run(project, sandbox, offline=False)

    assert outcome.status is expected_status
    assert outcome.reason_code == expected_code
    assert outcome.version == expected_version
    assert outcome.raw_findings == []
    assert "RAW_STAGE_CANARY" not in repr(outcome)
    assert not (sandbox / "stage-gitleaks").exists()
    assert not (sandbox / "gitleaks.json").exists()
    assert not (sandbox / "empty-gitleaks-ignore").exists()


# ---------------------------------------------------------------------------
# Exact command, environment, staging and parsing


def test_gitleaks_exact_command_env_stage_and_parses_masked_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_project(tmp_path)
    before_digest = tree_digest(project.root)
    sandbox = tmp_path.resolve() / "sandbox"
    probe_calls: list[list[str]] = []
    fake_exe = _setup_runner(tmp_path, monkeypatch, probe_calls=probe_calls)
    calls: list[dict[str, Any]] = []
    observed: dict[str, Any] = {}
    expected_stage = (sandbox / "stage-gitleaks").resolve()

    def before(argv: list[str], kwargs: dict[str, Any]) -> None:
        stage_root = Path(argv[2])
        observed["stage_root"] = stage_root
        observed["stage_matches_expected"] = stage_root == expected_stage
        observed["stage_exists"] = stage_root.is_dir()
        observed["staged_app"] = (stage_root / "app.py").read_text(encoding="utf-8")
        observed["staged_util"] = (stage_root / "pkg" / "util.js").is_file()
        observed["hostile_config_staged"] = (stage_root / ".gitleaks.toml").exists()
        observed["hostile_ignore_staged"] = (stage_root / ".gitleaksignore").exists()
        ignore_dir = Path(argv[argv.index("--gitleaks-ignore-path") + 1])
        observed["ignore_dir_exists"] = ignore_dir.is_dir()
        observed["ignore_dir_entries"] = list(ignore_dir.iterdir())
        report_path = Path(argv[argv.index("--report-path") + 1])
        observed["report_path"] = report_path
        entries = [
            _valid_entry(stage_root, start_line=1, end_line=2),
            _valid_entry(
                stage_root,
                rule_id="vibecheck-github-pat",
                file_value="pkg/util.js",
                start_line=1,
                include_end=False,
                Match="RAW_MATCH_CANARY_2",
                Secret="RAW_SECRET_CANARY_2",
            ),
        ]
        report_path.write_text(json.dumps(entries), encoding="utf-8")

    monkeypatch.setenv("GITLEAKS_CONFIG", str(project.root / ".gitleaks.toml"))
    monkeypatch.setenv("GITLEAKS_CONFIG_TOML", "RAW_ENV_CONFIG_CANARY")
    monkeypatch.setenv("GITLEAKS_OTHER", "RAW_ENV_OTHER_CANARY")
    _install_run(
        monkeypatch,
        captured=calls,
        before=before,
        result=_result(1, "RAW_STDOUT_CANARY", "RAW_STDERR_CANARY"),
    )

    outcome = gitleaks.run(project, sandbox, offline=True)

    assert probe_calls == [[str(fake_exe), "version"]]
    assert outcome.tool == "gitleaks"
    assert outcome.status is CheckStatus.RAN
    assert outcome.version == "8.30.1"
    assert outcome.reason_code == ""
    assert outcome.reason == ""
    assert outcome.note == ""
    assert len(calls) == 1
    call = calls[0]
    expected_argv = [
        str(fake_exe),
        "dir",
        str(expected_stage),
        "--config",
        str(gitleaks.GITLEAKS_CONFIG_PATH),
        "--report-format",
        "json",
        "--report-path",
        str(sandbox / "gitleaks.json"),
        "--redact=100",
        "--ignore-gitleaks-allow",
        "--gitleaks-ignore-path",
        str(sandbox / "empty-gitleaks-ignore"),
        "--no-banner",
        "--no-color",
        "--max-target-megabytes",
        "10",
        "--timeout",
        "60",
    ]
    assert call["argv"] == expected_argv
    assert Path(call["cwd"]) == sandbox
    assert call["timeout"] == 90
    assert gitleaks.GITLEAKS_CONFIG_PATH != project.root / ".gitleaks.toml"
    assert str(project.root) not in call["argv"]
    assert str(project.root / ".gitleaks.toml") not in call["argv"]

    env = call["env"]
    assert env["HOME"] == str(sandbox / "home")
    assert env["TMPDIR"] == str(sandbox / "tmp")
    assert env["NO_COLOR"] == "1"
    assert env["PYTHONIOENCODING"] == "utf-8"
    for key in ("GITLEAKS_CONFIG", "GITLEAKS_CONFIG_TOML", "GITLEAKS_OTHER"):
        assert key not in env
    assert not any(key.upper().startswith("GITLEAKS_") for key in env)
    assert "RAW_ENV_CONFIG_CANARY" not in repr(env)

    assert observed["stage_matches_expected"] is True
    assert observed["stage_exists"] is True
    assert observed["staged_app"]
    assert observed["staged_util"] is True
    assert observed["hostile_config_staged"] is False
    assert observed["hostile_ignore_staged"] is False
    assert observed["ignore_dir_exists"] is True
    assert observed["ignore_dir_entries"] == []
    assert observed["report_path"] == sandbox / "gitleaks.json"

    assert [(f.rule, f.file, f.line, f.end_line) for f in outcome.raw_findings] == [
        ("gitleaks/vibecheck-aws-access-token", "app.py", 1, 2),
        ("gitleaks/vibecheck-github-pat", "pkg/util.js", 1, None),
    ]
    first = outcome.raw_findings[0]
    assert first.tool == "gitleaks"
    assert first.snippet == 'AWS_KEY = "[REDACTED]"'
    assert FAKE_AWS_KEY not in first.snippet
    assert "[REDACTED]" in first.snippet
    assert outcome.raw_findings[1].snippet == "const value = 1;"
    assert outcome.raw_findings[0].metadata == {}

    dumped = repr(outcome)
    for canary in (
        "RAW_MATCH_CANARY",
        "RAW_MATCH_CANARY_2",
        "RAW_SECRET_CANARY_2",
        "RAW_DESCRIPTION_CANARY",
        "RAW_FINGERPRINT_CANARY",
        "RAW_TAG_CANARY",
        "RAW_AUTHOR_CANARY",
        "RAW_COMMIT_CANARY",
        "RAW_EMAIL_CANARY",
        "RAW_DATE_CANARY",
        "RAW_MESSAGE_CANARY",
        "RAW_STDOUT_CANARY",
        "RAW_STDERR_CANARY",
        FAKE_AWS_KEY,
    ):
        assert canary not in dumped

    assert not (sandbox / "gitleaks.json").exists()
    assert not (sandbox / "stage-gitleaks").exists()
    assert not (sandbox / "empty-gitleaks-ignore").exists()
    assert tree_digest(project.root) == before_digest


@pytest.mark.parametrize("offline", [False, True])
def test_gitleaks_offline_runs_identically(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, offline: bool
) -> None:
    project = _make_project(tmp_path)
    _setup_runner(tmp_path, monkeypatch)
    sandbox = tmp_path.resolve() / "sandbox"
    calls: list[dict[str, Any]] = []
    _install_run(
        monkeypatch,
        report="[]",
        result=_result(0),
        captured=calls,
    )

    outcome = gitleaks.run(project, sandbox, offline=offline)

    assert outcome.status is CheckStatus.RAN
    assert outcome.raw_findings == []
    assert outcome.version == "8.30.1"
    assert len(calls) == 1
    assert not (sandbox / "gitleaks.json").exists()
    assert not (sandbox / "stage-gitleaks").exists()


def test_gitleaks_version_probe_failure_is_none_not_fatal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_project(tmp_path)
    _setup_runner(tmp_path, monkeypatch, version=None)
    _install_run(monkeypatch, report="[]", result=_result(0))

    outcome = gitleaks.run(project, tmp_path.resolve() / "sandbox", offline=False)

    assert outcome.status is CheckStatus.RAN
    assert outcome.version is None
    assert outcome.raw_findings == []


@pytest.mark.parametrize(
    ("returncode", "expected_status", "expected_code", "expected_version"),
    [
        (0, CheckStatus.RAN, "", "8.30.1"),
        (1, CheckStatus.FAILED, "unexpected_exit", "8.30.1"),
    ],
)
def test_gitleaks_valid_empty_report_exit_semantics(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    returncode: int,
    expected_status: CheckStatus,
    expected_code: str,
    expected_version: str,
) -> None:
    project = _make_project(tmp_path)
    _setup_runner(tmp_path, monkeypatch)
    sandbox = tmp_path.resolve() / "sandbox"
    _install_run(monkeypatch, report="[]", result=_result(returncode))

    outcome = gitleaks.run(project, sandbox, offline=False)

    assert outcome.status is expected_status
    assert outcome.reason_code == expected_code
    assert outcome.version == expected_version
    assert outcome.raw_findings == []
    assert not (sandbox / "gitleaks.json").exists()
    assert not (sandbox / "stage-gitleaks").exists()


@pytest.mark.parametrize("returncode", [0, 1])
def test_gitleaks_nonempty_report_exit_zero_or_one_ran_and_keeps_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, returncode: int
) -> None:
    project = _make_project(tmp_path)
    _setup_runner(tmp_path, monkeypatch)
    sandbox = tmp_path.resolve() / "sandbox"
    stage_root = sandbox / "stage-gitleaks"

    # Build the report inside the fake run once the stage path is known.
    def fake_run(argv: list[str], **kwargs: Any) -> proc.ProcResult:
        del kwargs
        real_stage = Path(argv[2])
        assert real_stage == stage_root.resolve()
        report_path = Path(argv[argv.index("--report-path") + 1])
        report_path.write_text(
            json.dumps([_valid_entry(real_stage)]),
            encoding="utf-8",
        )
        return _result(returncode)

    monkeypatch.setattr(proc, "run", fake_run)

    outcome = gitleaks.run(project, sandbox, offline=False)

    assert outcome.status is CheckStatus.RAN
    assert outcome.reason_code == ""
    assert outcome.version == "8.30.1"
    assert [f.rule for f in outcome.raw_findings] == ["gitleaks/vibecheck-aws-access-token"]
    assert outcome.raw_findings[0].file == "app.py"
    assert not (sandbox / "gitleaks.json").exists()
    assert not (sandbox / "stage-gitleaks").exists()


# ---------------------------------------------------------------------------
# Failure semantics, malformed results and cleanup


def test_gitleaks_unexpected_exit_timeout_and_truncation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_project(tmp_path)
    _setup_runner(tmp_path, monkeypatch)
    sandbox = tmp_path.resolve() / "sandbox"
    stage_root = sandbox / "stage-gitleaks"

    def write_report_and_return(result: proc.ProcResult) -> Any:
        def fake_run(argv: list[str], **kwargs: Any) -> proc.ProcResult:
            del kwargs
            real_stage = Path(argv[2])
            assert real_stage == stage_root.resolve()
            report_path = Path(argv[argv.index("--report-path") + 1])
            report_path.write_text(
                json.dumps([_valid_entry(real_stage)]),
                encoding="utf-8",
            )
            return result

        return fake_run

    monkeypatch.setattr(proc, "run", write_report_and_return(_result(2)))
    outcome = gitleaks.run(project, sandbox, offline=False)
    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "unexpected_exit"
    assert outcome.version == "8.30.1"
    assert len(outcome.raw_findings) == 1
    assert not (sandbox / "gitleaks.json").exists()
    assert not (sandbox / "stage-gitleaks").exists()

    monkeypatch.setattr(
        proc,
        "run",
        write_report_and_return(_result(1, timed_out=True)),
    )
    outcome = gitleaks.run(project, sandbox, offline=False)
    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "timeout"
    assert outcome.version == "8.30.1"
    assert len(outcome.raw_findings) == 1
    assert not (sandbox / "gitleaks.json").exists()
    assert not (sandbox / "stage-gitleaks").exists()

    monkeypatch.setattr(
        proc,
        "run",
        write_report_and_return(_result(0, truncated=True)),
    )
    outcome = gitleaks.run(project, sandbox, offline=False)
    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "invalid_output"
    assert outcome.version == "8.30.1"
    assert len(outcome.raw_findings) == 1
    assert not (sandbox / "gitleaks.json").exists()
    assert not (sandbox / "stage-gitleaks").exists()

    # Missing report on timeout/truncation still reports the controlling failure.
    monkeypatch.setattr(proc, "run", lambda argv, **kwargs: _result(0, timed_out=True))
    outcome = gitleaks.run(project, sandbox, offline=False)
    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "timeout"
    assert outcome.raw_findings == []

    monkeypatch.setattr(proc, "run", lambda argv, **kwargs: _result(0, truncated=True))
    outcome = gitleaks.run(project, sandbox, offline=False)
    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "invalid_output"
    assert outcome.raw_findings == []


@pytest.mark.parametrize(
    ("report", "expected_code"),
    [
        (None, "missing_output"),
        ("", "invalid_output"),
        ("not json RAW_STDOUT_CANARY", "invalid_output"),
        ("{}", "invalid_output"),
        ('"string"', "invalid_output"),
        ("null", "invalid_output"),
        ("[] trailing", "invalid_output"),
        (json.dumps({"RuleID": "vibecheck-aws-access-token"}), "invalid_output"),
    ],
)
def test_gitleaks_invalid_or_missing_report_fails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    report: str | None,
    expected_code: str,
) -> None:
    project = _make_project(tmp_path)
    _setup_runner(tmp_path, monkeypatch)
    sandbox = tmp_path.resolve() / "sandbox"
    _install_run(monkeypatch, report=report, result=_result(0))

    outcome = gitleaks.run(project, sandbox, offline=False)

    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == expected_code
    assert outcome.version == "8.30.1"
    assert outcome.raw_findings == []
    assert "RAW_STDOUT_CANARY" not in repr(outcome)
    assert not (sandbox / "gitleaks.json").exists()
    assert not (sandbox / "stage-gitleaks").exists()
    assert not (sandbox / "empty-gitleaks-ignore").exists()


def test_gitleaks_missing_report_with_exit_one_is_missing_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_project(tmp_path)
    _setup_runner(tmp_path, monkeypatch)
    sandbox = tmp_path.resolve() / "sandbox"
    _install_run(monkeypatch, report=None, result=_result(1))

    outcome = gitleaks.run(project, sandbox, offline=False)

    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "missing_output"
    assert outcome.raw_findings == []


def test_gitleaks_unexpected_exit_without_report_is_unexpected_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_project(tmp_path)
    _setup_runner(tmp_path, monkeypatch)
    sandbox = tmp_path.resolve() / "sandbox"
    _install_run(monkeypatch, report=None, result=_result(2))

    outcome = gitleaks.run(project, sandbox, offline=False)

    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "unexpected_exit"
    assert outcome.raw_findings == []


def test_gitleaks_oversize_report_fails_and_is_deleted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_project(tmp_path)
    _setup_runner(tmp_path, monkeypatch)
    sandbox = tmp_path.resolve() / "sandbox"
    monkeypatch.setattr(gitleaks, "_REPORT_MAX_BYTES", 1)
    _install_run(monkeypatch, report="[]", result=_result(0))

    outcome = gitleaks.run(project, sandbox, offline=False)

    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code in {"missing_output", "invalid_output"}
    assert outcome.raw_findings == []
    assert not (sandbox / "gitleaks.json").exists()
    assert not (sandbox / "stage-gitleaks").exists()


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlink semantics")
def test_gitleaks_rejects_symlink_report_without_reading_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_project(tmp_path)
    _setup_runner(tmp_path, monkeypatch)
    sandbox = tmp_path.resolve() / "sandbox"
    outside = tmp_path.resolve() / "outside.json"
    outside.write_text(json.dumps([_valid_entry(sandbox / "stage-gitleaks")]), encoding="utf-8")

    def fake_run(argv: list[str], **kwargs: Any) -> proc.ProcResult:
        del kwargs
        Path(argv[argv.index("--report-path") + 1]).symlink_to(outside)
        return _result(1)

    monkeypatch.setattr(proc, "run", fake_run)

    outcome = gitleaks.run(project, sandbox, offline=False)

    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code in {"missing_output", "invalid_output"}
    assert outcome.raw_findings == []
    assert outside.exists()
    assert not (sandbox / "gitleaks.json").exists()
    assert not (sandbox / "gitleaks.json").is_symlink()
    assert not (sandbox / "stage-gitleaks").exists()


def test_gitleaks_non_regular_report_path_fails_and_is_cleaned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_project(tmp_path)
    _setup_runner(tmp_path, monkeypatch)
    sandbox = tmp_path.resolve() / "sandbox"
    stage_root = sandbox / "stage-gitleaks"

    def fake_run(argv: list[str], **kwargs: Any) -> proc.ProcResult:
        del kwargs
        real_stage = Path(argv[2])
        assert real_stage == stage_root.resolve()
        report_path = Path(argv[argv.index("--report-path") + 1])
        report_path.mkdir()
        (report_path / "inside.txt").write_text("x", encoding="utf-8")
        return _result(0)

    monkeypatch.setattr(proc, "run", fake_run)

    outcome = gitleaks.run(project, sandbox, offline=False)

    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code in {"missing_output", "invalid_output"}
    assert outcome.raw_findings == []
    assert not (sandbox / "gitleaks.json").exists()
    assert not (sandbox / "stage-gitleaks").exists()


def _without(key: str) -> dict[str, object]:
    entry = _valid_entry(Path("STAGE_ROOT"))
    entry.pop(key)
    return entry


_BAD_ENTRIES: list[object] = [
    "not-a-dict",
    _without("RuleID"),
    _valid_entry(Path("STAGE_ROOT"), rule_id=""),
    _valid_entry(Path("STAGE_ROOT"), rule_id="bad/rule"),
    _valid_entry(Path("STAGE_ROOT"), rule_id="bad rule"),
    _valid_entry(Path("STAGE_ROOT"), rule_id="-bad"),
    _valid_entry(Path("STAGE_ROOT"), rule_id=123),
    _without("File"),
    _valid_entry(Path("STAGE_ROOT"), file_value="/etc/passwd"),
    _valid_entry(Path("STAGE_ROOT"), file_value="../outside.py"),
    _valid_entry(Path("STAGE_ROOT"), file_value="STAGE_ROOT/../outside.py"),
    _valid_entry(Path("STAGE_ROOT"), file_value="OUTSIDE_ROOT/outside.py"),
    _valid_entry(Path("STAGE_ROOT"), file_value=123),
    _without("StartLine"),
    _valid_entry(Path("STAGE_ROOT"), start_line=0),
    _valid_entry(Path("STAGE_ROOT"), start_line=-1),
    _valid_entry(Path("STAGE_ROOT"), start_line=True),
    _valid_entry(Path("STAGE_ROOT"), start_line="1"),
    _valid_entry(Path("STAGE_ROOT"), start_line=1.5),
    _valid_entry(Path("STAGE_ROOT"), start_line=None),
    _valid_entry(Path("STAGE_ROOT"), start_line=2, end_line=1),
    _valid_entry(Path("STAGE_ROOT"), start_line=1, end_line=0),
    _valid_entry(Path("STAGE_ROOT"), start_line=1, end_line=True),
    _valid_entry(Path("STAGE_ROOT"), start_line=1, end_line="2"),
    _valid_entry(Path("STAGE_ROOT"), start_line=1, end_line=1.5),
    _valid_entry(Path("STAGE_ROOT"), start_line=1, end_line=None),
]


@pytest.mark.parametrize("bad_entry", _BAD_ENTRIES)
def test_gitleaks_malformed_entry_keeps_valid_findings_and_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_entry: object
) -> None:
    project = _make_project(tmp_path)
    _setup_runner(tmp_path, monkeypatch)
    sandbox = tmp_path.resolve() / "sandbox"
    stage_root = (sandbox / "stage-gitleaks").resolve()

    def substitute(value: object) -> object:
        if isinstance(value, dict):
            return {key: substitute(child) for key, child in value.items()}
        if isinstance(value, list):
            return [substitute(child) for child in value]
        if isinstance(value, str):
            return value.replace("STAGE_ROOT", str(stage_root)).replace(
                "OUTSIDE_ROOT", str(tmp_path.resolve())
            )
        return value

    payload = [substitute(_valid_entry(stage_root)), substitute(bad_entry)]

    def fake_run(argv: list[str], **kwargs: Any) -> proc.ProcResult:
        del kwargs
        report_path = Path(argv[argv.index("--report-path") + 1])
        report_path.write_text(json.dumps(payload), encoding="utf-8")
        return _result(1)

    monkeypatch.setattr(proc, "run", fake_run)

    outcome = gitleaks.run(project, sandbox, offline=False)

    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "malformed_output"
    assert outcome.version == "8.30.1"
    assert [f.rule for f in outcome.raw_findings] == ["gitleaks/vibecheck-aws-access-token"]
    assert outcome.raw_findings[0].file == "app.py"
    assert outcome.raw_findings[0].line == 1
    assert outcome.raw_findings[0].end_line == 1
    dumped = repr(outcome)
    for canary in (
        "RAW_MATCH_CANARY",
        "RAW_DESCRIPTION_CANARY",
        "RAW_FINGERPRINT_CANARY",
        "RAW_TAG_CANARY",
        FAKE_AWS_KEY,
    ):
        assert canary not in dumped
    assert not (sandbox / "gitleaks.json").exists()
    assert not (sandbox / "stage-gitleaks").exists()


def test_gitleaks_stale_report_is_discarded_before_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_project(tmp_path)
    _setup_runner(tmp_path, monkeypatch)
    sandbox = tmp_path.resolve() / "sandbox"
    sandbox.mkdir()
    stage_root = sandbox / "stage-gitleaks"
    stale = [(_valid_entry(stage_root.resolve()))]
    (sandbox / "gitleaks.json").write_text(json.dumps(stale), encoding="utf-8")

    def fake_run(argv: list[str], **kwargs: Any) -> proc.ProcResult:
        del argv, kwargs
        assert not (sandbox / "gitleaks.json").exists()
        return _result(0)

    monkeypatch.setattr(proc, "run", fake_run)

    outcome = gitleaks.run(project, sandbox, offline=False)

    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "missing_output"
    assert outcome.raw_findings == []
    assert not (sandbox / "gitleaks.json").exists()
    assert not (sandbox / "stage-gitleaks").exists()


@pytest.mark.parametrize(
    "exc",
    [
        OSError("RAW_EXCEPTION_CANARY spawn failed"),
        ValueError("RAW_EXCEPTION_CANARY bad argv"),
        RuntimeError("RAW_EXCEPTION_CANARY boom"),
    ],
)
def test_gitleaks_proc_exception_is_tool_error_and_cleans_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exc: Exception
) -> None:
    project = _make_project(tmp_path)
    _setup_runner(tmp_path, monkeypatch)
    sandbox = tmp_path.resolve() / "sandbox"
    stage_root = (sandbox / "stage-gitleaks").resolve()

    def fake_run(argv: list[str], **kwargs: Any) -> proc.ProcResult:
        del kwargs
        assert Path(argv[2]) == stage_root
        report_path = Path(argv[argv.index("--report-path") + 1])
        report_path.write_text(json.dumps([_valid_entry(stage_root)]), encoding="utf-8")
        raise exc

    monkeypatch.setattr(proc, "run", fake_run)

    outcome = gitleaks.run(project, sandbox, offline=False)

    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "tool_error"
    assert outcome.version == "8.30.1"
    assert outcome.raw_findings == []
    assert "RAW_EXCEPTION_CANARY" not in outcome.reason
    assert not (sandbox / "gitleaks.json").exists()
    assert not (sandbox / "stage-gitleaks").exists()
    assert not (sandbox / "empty-gitleaks-ignore").exists()


# ---------------------------------------------------------------------------
# Optional live Gitleaks scanner test


@pytest.mark.scanner
def test_gitleaks_live_installed_binary_detects_fake_aws_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    require_tool("gitleaks", impact="live Gitleaks runner not verified")
    monkeypatch.setenv(
        "PATH",
        os.pathsep.join([str(VENV_BIN), os.environ.get("PATH", "")]),
    )
    project_dir = tmp_path.resolve() / "project"
    _write(project_dir / "app.py", f'AWS_KEY = "{FAKE_AWS_KEY}"\n')
    project = detect_project(project_dir)
    before_digest = tree_digest(project_dir)
    sandbox = tmp_path.resolve() / "sandbox"

    try:
        outcome = gitleaks.run(project, sandbox, offline=True)
    finally:
        shutil.rmtree(sandbox, ignore_errors=True)

    assert outcome.tool == "gitleaks"
    assert outcome.status is CheckStatus.RAN
    assert outcome.version == "8.30.1"
    assert outcome.reason_code == ""
    assert len(outcome.raw_findings) == 1
    finding = outcome.raw_findings[0]
    assert finding.tool == "gitleaks"
    assert finding.rule == "gitleaks/vibecheck-aws-access-token"
    assert finding.file == "app.py"
    assert finding.line == 1
    assert "[REDACTED]" in finding.snippet
    assert FAKE_AWS_KEY not in finding.snippet
    assert FAKE_AWS_KEY not in repr(outcome)
    assert tree_digest(project_dir) == before_digest
    assert not (sandbox / "stage-gitleaks").exists()
    assert not (sandbox / "gitleaks.json").exists()
    assert not (sandbox / "empty-gitleaks-ignore").exists()
