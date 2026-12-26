"""CORE-safe tests for the Semgrep runner (no Semgrep install or live run)."""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest
from tests.helpers import FAKE_AWS_KEY, FAKE_DB_PASSWORD, tree_digest

from vibecheck import proc, staging
from vibecheck.detect import ProjectInfo, detect_project
from vibecheck.models import CheckStatus
from vibecheck.runners import base as runner_base
from vibecheck.runners import semgrep

PREFIX = [sys.executable, "-I", "-m", "semgrep"]
VERSION = "1.190.0"
NOT_APPLICABLE_REASON = "No Python or JavaScript/TypeScript files were found in this project."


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
    _write(project_dir / ".semgrep.yml", "rules: []\n")
    _write(project_dir / ".semgrep.yaml", "rules: []\n")
    _write(project_dir / ".semgrepignore", "app.py\n")
    _write(project_dir / ".gitleaks.toml", "[[rules]]\nid = 'hostile'\n")
    _write(project_dir / ".gitleaksignore", "app.py\n")
    _write(project_dir / ".git" / "config", "[core]\n")
    _write(project_dir / "node_modules" / "dep.js", "evil();\n")
    return detect_project(project_dir)


def _setup_runner(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    value: tuple[list[str], str | None] | None = (list(PREFIX), VERSION),
    captured: list[tuple[str, str, Path]] | None = None,
    expected_root: Path | None = None,
) -> None:
    root = expected_root if expected_root is not None else tmp_path.resolve() / "project"

    def fake_resolve(
        module: str, executable_name: str, project_root: Path
    ) -> tuple[list[str], str | None] | None:
        if captured is not None:
            captured.append((module, executable_name, project_root))
        assert module == "semgrep"
        assert executable_name == "semgrep"
        assert project_root == root
        return value

    monkeypatch.setattr(runner_base, "resolve_python_tool", fake_resolve)


def _forbid(*args: Any, **kwargs: Any) -> Any:
    raise AssertionError("must not be called")


def _install_run(
    monkeypatch: pytest.MonkeyPatch,
    *,
    result: proc.ProcResult | None = None,
    stdout: str = "",
    captured: list[dict[str, Any]] | None = None,
    before: Any = None,
) -> None:
    def fake_run(argv: list[str], **kwargs: Any) -> proc.ProcResult:
        if captured is not None:
            captured.append({"argv": list(argv), **kwargs})
        if before is not None:
            before(argv, kwargs)
        if result is not None:
            return result
        return _result(0, stdout)

    monkeypatch.setattr(proc, "run", fake_run)


def _payload(
    stage_root: Path,
    *,
    entries: list[object] | None = None,
    errors: list[object] | None = None,
    **extra: object,
) -> str:
    return json.dumps(
        {
            "results": entries or [],
            "errors": errors or [],
            "RAW_STDOUT_TOP_CANARY": True,
            **extra,
        }
    )


def _valid_entry(
    stage_root: Path,
    *,
    check_id: object = "vibecheck-py-verify-false",
    file_value: object = None,
    start_line: int = 1,
    end_line: object = 2,
    include_end: bool = True,
    **overrides: object,
) -> dict[str, object]:
    if file_value is None:
        file_value = str(stage_root / "app.py")
    entry: dict[str, object] = {
        "check_id": check_id,
        "path": file_value,
        "start": {"line": start_line, "col": 1, "offset": 0},
        "end": {"line": end_line, "col": 10, "offset": 9} if include_end else {"line": 1},
        "extra": {
            "message": "RAW_MESSAGE_CANARY",
            "lines": f"RAW_LINES_CANARY {FAKE_AWS_KEY}",
            "metadata": {"source": "RAW_METADATA_CANARY"},
            "fingerprint": "RAW_FINGERPRINT_CANARY",
            "fix": "RAW_FIX_CANARY",
            "severity": "ERROR",
        },
        "metavars": {"$X": {"abstract_content": "RAW_METAVAR_CANARY"}},
        "fingerprint": "RAW_TOP_FINGERPRINT_CANARY",
        "is_ignored": False,
    }
    if not include_end:
        entry.pop("end")
    entry.update(overrides)
    return entry


def _without(key: str, entry: dict[str, object] | None = None) -> dict[str, object]:
    item = dict(entry) if entry is not None else _valid_entry(Path("STAGE_ROOT"))
    item.pop(key)
    return item


def _substitute(value: object, stage_root: Path, outside_root: Path) -> object:
    if isinstance(value, dict):
        return {key: _substitute(child, stage_root, outside_root) for key, child in value.items()}
    if isinstance(value, list):
        return [_substitute(child, stage_root, outside_root) for child in value]
    if isinstance(value, str):
        return value.replace("STAGE_ROOT", str(stage_root)).replace(
            "OUTSIDE_ROOT", str(outside_root)
        )
    return value


def _run_payload(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    entries: list[object] | None = None,
    errors: list[object] | None = None,
    returncode: int = 0,
    result: proc.ProcResult | None = None,
    before: Any = None,
) -> tuple[Any, Path, Path]:
    project = _make_project(tmp_path)
    _setup_runner(tmp_path, monkeypatch)
    sandbox = tmp_path.resolve() / "sandbox"
    stage_root = (sandbox / "stage-semgrep").resolve()

    def fake_run(argv: list[str], **kwargs: Any) -> proc.ProcResult:
        del argv
        real_stage = Path(kwargs["cwd"])
        assert real_stage == stage_root
        if before is not None:
            before(kwargs)
        if result is not None:
            return result
        payload = _substitute(
            {"entries": entries or [], "errors": errors or []},
            real_stage,
            tmp_path.resolve(),
        )
        assert isinstance(payload, dict)
        raw_entries = payload["entries"]
        raw_errors = payload["errors"]
        assert isinstance(raw_entries, list)
        assert isinstance(raw_errors, list)
        stdout = _payload(real_stage, entries=raw_entries, errors=raw_errors)
        return _result(returncode, stdout)

    monkeypatch.setattr(proc, "run", fake_run)
    outcome = semgrep.run(project, sandbox, offline=False)
    return outcome, sandbox, project.root


# ---------------------------------------------------------------------------
# Constants and simple skip paths


def test_semgrep_constants_and_bundled_config() -> None:
    assert semgrep.TOOL_ID == "semgrep"
    assert semgrep.SEMGREP_CONFIG_PATH.is_absolute()
    assert semgrep.SEMGREP_CONFIG_PATH.is_file()
    assert semgrep.SEMGREP_CONFIG_PATH.as_posix().endswith(
        "src/vibecheck/rules/semgrep/vibecheck.yml"
    )
    assert semgrep.SEMGREP_TIMEOUT_SECONDS == 120.0


@pytest.mark.parametrize("with_package_json", [False, True])
def test_semgrep_not_applicable_without_python_or_javascript(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    with_package_json: bool,
) -> None:
    project_dir = tmp_path.resolve() / "project"
    project_dir.mkdir(parents=True)
    if with_package_json:
        _write(project_dir / "package.json", '{"name": "demo"}\n')
    _write(project_dir / "README.md", "No code here.\n")
    project = detect_project(project_dir)
    monkeypatch.setattr(runner_base, "resolve_python_tool", _forbid)
    monkeypatch.setattr(staging, "stage_project", _forbid)
    monkeypatch.setattr(proc, "run", _forbid)
    sandbox = tmp_path.resolve() / "sandbox"

    outcome = semgrep.run(project, sandbox, offline=False)

    assert outcome.tool == "semgrep"
    assert outcome.status is CheckStatus.NOT_APPLICABLE
    assert outcome.reason_code == "no_python_or_javascript_files"
    assert outcome.reason == NOT_APPLICABLE_REASON
    assert outcome.version is None
    assert outcome.raw_findings == []
    assert not sandbox.exists()


def test_semgrep_javascript_only_project_is_applicable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project_dir = tmp_path.resolve() / "project"
    _write(project_dir / "index.js", "console.log('ok');\n")
    project = detect_project(project_dir)
    resolve_calls: list[tuple[str, str, Path]] = []
    _setup_runner(tmp_path, monkeypatch, captured=resolve_calls)
    observed: dict[str, bool] = {}

    def before(argv: list[str], kwargs: dict[str, Any]) -> None:
        del argv
        observed["staged_js"] = (Path(kwargs["cwd"]) / "index.js").is_file()

    _install_run(
        monkeypatch,
        stdout=json.dumps({"results": [], "errors": []}),
        before=before,
    )
    sandbox = tmp_path.resolve() / "sandbox"

    outcome = semgrep.run(project, sandbox, offline=False)

    assert resolve_calls == [("semgrep", "semgrep", project.root)]
    assert outcome.status is CheckStatus.RAN
    assert outcome.version == VERSION
    assert observed["staged_js"] is True
    assert not (sandbox / "stage-semgrep").exists()


@pytest.mark.parametrize("mode", ["missing", "exception"])
def test_semgrep_missing_or_exploding_resolver_skips_without_spawn(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
) -> None:
    project = _make_project(tmp_path)
    calls: list[tuple[str, str, Path]] = []

    def fake_resolve(
        module: str, executable_name: str, project_root: Path
    ) -> tuple[list[str], str | None] | None:
        calls.append((module, executable_name, project_root))
        if mode == "exception":
            raise RuntimeError("RAW_RESOLVER_CANARY")
        return None

    monkeypatch.setattr(runner_base, "resolve_python_tool", fake_resolve)
    monkeypatch.setattr(staging, "stage_project", _forbid)
    monkeypatch.setattr(proc, "run", _forbid)
    sandbox = tmp_path.resolve() / "sandbox"

    outcome = semgrep.run(project, sandbox, offline=False)

    assert calls == [("semgrep", "semgrep", project.root)]
    assert outcome.tool == "semgrep"
    assert outcome.status is CheckStatus.SKIPPED
    assert outcome.reason_code == "tool_missing"
    assert "Semgrep" in outcome.reason
    assert "1.190.0" in outcome.reason
    assert "RAW_RESOLVER_CANARY" not in repr(outcome)
    assert outcome.version is None
    assert outcome.raw_findings == []
    assert not sandbox.exists()


@pytest.mark.parametrize(
    ("stage_code", "expected_status", "expected_code", "expected_version"),
    [
        ("stage_limit_exceeded", CheckStatus.SKIPPED, "stage_limit_exceeded", None),
        ("stage_unreadable", CheckStatus.FAILED, "stage_error", VERSION),
        ("stage_destination_unsafe", CheckStatus.FAILED, "stage_error", VERSION),
    ],
)
def test_semgrep_stage_error_mapping_and_cleanup(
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
        del root
        destination.mkdir(parents=True, exist_ok=True)
        (destination / "partial.txt").write_text("partial\n", encoding="utf-8")
        raise staging.StageError(stage_code, "RAW_STAGE_CANARY")

    monkeypatch.setattr(staging, "stage_project", fail_stage)
    monkeypatch.setattr(proc, "run", _forbid)

    outcome = semgrep.run(project, sandbox, offline=False)

    assert outcome.status is expected_status
    assert outcome.reason_code == expected_code
    assert outcome.version == expected_version
    assert outcome.raw_findings == []
    assert "RAW_STAGE_CANARY" not in repr(outcome)
    assert "RAW_STAGE_CANARY" not in outcome.reason
    assert not (sandbox / "stage-semgrep").exists()


# ---------------------------------------------------------------------------
# Exact command, environment, staging and parsing


def test_semgrep_exact_command_env_stage_and_parses_masked_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_project(tmp_path)
    before_digest = tree_digest(project.root)
    sandbox = tmp_path.resolve() / "sandbox"
    expected_stage = (sandbox / "stage-semgrep").resolve()
    resolve_calls: list[tuple[str, str, Path]] = []
    _setup_runner(tmp_path, monkeypatch, captured=resolve_calls)
    calls: list[dict[str, Any]] = []
    observed: dict[str, Any] = {}

    def before(argv: list[str], kwargs: dict[str, Any]) -> None:
        del argv
        stage_root = Path(kwargs["cwd"])
        observed["stage_root"] = stage_root
        observed["stage_matches_expected"] = stage_root == expected_stage
        observed["stage_exists"] = stage_root.is_dir()
        observed["staged_app"] = (stage_root / "app.py").read_text(encoding="utf-8")
        observed["staged_util"] = (stage_root / "pkg" / "util.js").is_file()
        for name in (
            ".semgrep.yml",
            ".semgrep.yaml",
            ".semgrepignore",
            ".gitleaks.toml",
            ".gitleaksignore",
            ".git",
            "node_modules",
        ):
            observed[f"hostile_{name}"] = (stage_root / name).exists()
        entries = [
            _valid_entry(stage_root, start_line=1, end_line=2),
            _valid_entry(
                stage_root,
                check_id="vibecheck-sql-string-building",
                file_value="pkg/util.js",
                start_line=1,
                include_end=False,
            ),
        ]
        kwargs["_stdout"] = _payload(stage_root, entries=entries, errors=[])

    def fake_run(argv: list[str], **kwargs: Any) -> proc.ProcResult:
        calls.append({"argv": list(argv), **kwargs})
        before(argv, kwargs)
        return _result(1, str(kwargs.pop("_stdout")), "RAW_STDERR_CANARY")

    monkeypatch.setenv("SEMGREP_APP_TOKEN", "RAW_SEMGREP_TOKEN_CANARY")
    monkeypatch.setenv("SEMGREP_RULES", "RAW_SEMGREP_RULES_CANARY")
    monkeypatch.setenv("SEMGREP_SEND_METRICS", "RAW_SEMGREP_METRICS_CANARY")
    monkeypatch.setenv("SEMGREP_ENABLE_VERSION_CHECK", "RAW_SEMGREP_VERSION_CANARY")
    monkeypatch.setenv("SEMGREP_OTHER", "RAW_SEMGREP_OTHER_CANARY")
    monkeypatch.setattr(proc, "run", fake_run)

    outcome = semgrep.run(project, sandbox, offline=True)

    assert resolve_calls == [("semgrep", "semgrep", project.root)]
    assert outcome.tool == "semgrep"
    assert outcome.status is CheckStatus.RAN
    assert outcome.version == VERSION
    assert outcome.reason_code == ""
    assert outcome.reason == ""
    assert outcome.note == ""
    assert len(calls) == 1
    call = calls[0]
    expected_argv = [
        *PREFIX,
        "scan",
        "--config",
        str(semgrep.SEMGREP_CONFIG_PATH),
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
    assert call["argv"] == expected_argv
    assert Path(call["cwd"]) == expected_stage
    assert call["timeout"] == 120
    assert semgrep.SEMGREP_CONFIG_PATH != project.root / ".semgrep.yml"
    assert str(project.root) not in call["argv"]
    assert str(project.root / ".semgrep.yml") not in call["argv"]
    assert "." in call["argv"]

    env = call["env"]
    assert env["HOME"] == str(sandbox / "home")
    assert env["TMPDIR"] == str(sandbox / "tmp")
    assert env["NO_COLOR"] == "1"
    assert env["PYTHONIOENCODING"] == "utf-8"
    assert env["SEMGREP_SEND_METRICS"] == "off"
    assert env["SEMGREP_ENABLE_VERSION_CHECK"] == "0"
    assert "SEMGREP_APP_TOKEN" not in env
    assert "SEMGREP_RULES" not in env
    assert "SEMGREP_OTHER" not in env
    semgrep_keys = {key for key in env if key.upper().startswith("SEMGREP_")}
    assert semgrep_keys == {"SEMGREP_SEND_METRICS", "SEMGREP_ENABLE_VERSION_CHECK"}
    assert "RAW_SEMGREP_" not in repr(env)

    assert observed["stage_root"] == expected_stage
    assert observed["stage_matches_expected"] is True
    assert observed["stage_exists"] is True
    assert observed["staged_app"]
    assert observed["staged_util"] is True
    for name in (
        ".semgrep.yml",
        ".semgrep.yaml",
        ".semgrepignore",
        ".gitleaks.toml",
        ".gitleaksignore",
        ".git",
        "node_modules",
    ):
        assert observed[f"hostile_{name}"] is False

    assert [(f.rule, f.file, f.line, f.end_line) for f in outcome.raw_findings] == [
        ("semgrep/vibecheck-py-verify-false", "app.py", 1, 2),
        ("semgrep/vibecheck-sql-string-building", "pkg/util.js", 1, None),
    ]
    first = outcome.raw_findings[0]
    assert first.tool == "semgrep"
    assert first.snippet == 'AWS_KEY = "[REDACTED]"'
    assert FAKE_AWS_KEY not in first.snippet
    assert "[REDACTED]" in first.snippet
    assert first.metadata == {}
    assert outcome.raw_findings[1].snippet == "const value = 1;"

    dumped = repr(outcome)
    for canary in (
        "RAW_MESSAGE_CANARY",
        "RAW_LINES_CANARY",
        "RAW_METADATA_CANARY",
        "RAW_FINGERPRINT_CANARY",
        "RAW_FIX_CANARY",
        "RAW_METAVAR_CANARY",
        "RAW_TOP_FINGERPRINT_CANARY",
        "RAW_STDOUT_TOP_CANARY",
        "RAW_STDERR_CANARY",
        FAKE_AWS_KEY,
    ):
        assert canary not in dumped

    assert not (sandbox / "stage-semgrep").exists()
    assert tree_digest(project.root) == before_digest


@pytest.mark.parametrize("offline", [False, True])
def test_semgrep_offline_runs_identically(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, offline: bool
) -> None:
    project = _make_project(tmp_path)
    _setup_runner(tmp_path, monkeypatch)
    sandbox = tmp_path.resolve() / "sandbox"
    calls: list[dict[str, Any]] = []
    _install_run(
        monkeypatch,
        stdout=json.dumps({"results": [], "errors": []}),
        captured=calls,
    )

    outcome = semgrep.run(project, sandbox, offline=offline)

    assert outcome.status is CheckStatus.RAN
    assert outcome.raw_findings == []
    assert outcome.version == VERSION
    assert len(calls) == 1
    expected_argv = [
        *PREFIX,
        "scan",
        "--config",
        str(semgrep.SEMGREP_CONFIG_PATH),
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
    assert calls[0]["argv"] == expected_argv
    assert Path(calls[0]["cwd"]) == (sandbox / "stage-semgrep").resolve()
    assert calls[0]["timeout"] == 120
    assert not (sandbox / "stage-semgrep").exists()


def test_semgrep_version_none_still_scans(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = _make_project(tmp_path)
    _setup_runner(tmp_path, monkeypatch, value=(list(PREFIX), None))
    _install_run(monkeypatch, stdout=json.dumps({"results": [], "errors": []}))

    outcome = semgrep.run(project, tmp_path.resolve() / "sandbox", offline=False)

    assert outcome.status is CheckStatus.RAN
    assert outcome.version is None
    assert outcome.raw_findings == []
    assert outcome.reason_code == ""


def test_semgrep_runs_with_custom_resolved_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_project(tmp_path)
    fake_prefix = [str(tmp_path.resolve() / "tools" / "semgrep")]
    _setup_runner(tmp_path, monkeypatch, value=(fake_prefix, VERSION))
    calls: list[dict[str, Any]] = []
    _install_run(
        monkeypatch,
        stdout=json.dumps({"results": [], "errors": []}),
        captured=calls,
    )

    outcome = semgrep.run(project, tmp_path.resolve() / "sandbox", offline=False)

    assert outcome.status is CheckStatus.RAN
    assert calls[0]["argv"][:3] == [fake_prefix[0], "scan", "--config"]


# ---------------------------------------------------------------------------
# Exit, error and output-shape semantics


@pytest.mark.parametrize(
    ("returncode", "expected_status", "expected_code"),
    [
        (0, CheckStatus.RAN, ""),
        (1, CheckStatus.FAILED, "unexpected_exit"),
    ],
)
def test_semgrep_valid_empty_results_exit_semantics(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    returncode: int,
    expected_status: CheckStatus,
    expected_code: str,
) -> None:
    project = _make_project(tmp_path)
    _setup_runner(tmp_path, monkeypatch)
    sandbox = tmp_path.resolve() / "sandbox"
    _install_run(
        monkeypatch,
        result=_result(returncode, json.dumps({"results": [], "errors": []})),
    )

    outcome = semgrep.run(project, sandbox, offline=False)

    assert outcome.status is expected_status
    assert outcome.reason_code == expected_code
    assert outcome.version == VERSION
    assert outcome.raw_findings == []
    assert not (sandbox / "stage-semgrep").exists()


@pytest.mark.parametrize("returncode", [0, 1])
def test_semgrep_exit_zero_or_one_with_results_ran_and_keeps_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, returncode: int
) -> None:
    outcome, sandbox, _ = _run_payload(
        tmp_path,
        monkeypatch,
        entries=[_valid_entry(Path("STAGE_ROOT"))],
        returncode=returncode,
    )

    assert outcome.status is CheckStatus.RAN
    assert outcome.reason_code == ""
    assert outcome.version == VERSION
    assert [f.rule for f in outcome.raw_findings] == ["semgrep/vibecheck-py-verify-false"]
    assert outcome.raw_findings[0].file == "app.py"
    assert outcome.raw_findings[0].line == 1
    assert outcome.raw_findings[0].end_line == 2
    assert not (sandbox / "stage-semgrep").exists()


def test_semgrep_errors_nonempty_is_tool_errors_and_keeps_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    error_entry = {
        "message": "RAW_ERROR_MESSAGE_CANARY",
        "path": "RAW_ERROR_PATH_CANARY",
        "code": 2,
        "level": "error",
        "spans": [{"file": "RAW_ERROR_SPAN_CANARY"}],
    }
    for returncode, entries, expect_findings in (
        (0, [_valid_entry(Path("STAGE_ROOT"))], 1),
        (1, [_valid_entry(Path("STAGE_ROOT"))], 1),
        (1, [], 0),
        (0, [], 0),
    ):
        outcome, sandbox, _ = _run_payload(
            tmp_path / f"case-{returncode}-{len(entries)}",
            monkeypatch,
            entries=entries,
            errors=[error_entry],
            returncode=returncode,
        )
        assert outcome.status is CheckStatus.FAILED
        assert outcome.reason_code == "tool_errors"
        assert outcome.version == VERSION
        assert len(outcome.raw_findings) == expect_findings
        assert "RAW_ERROR_" not in repr(outcome)
        assert "RAW_ERROR_" not in outcome.reason
        assert "incomplete" in outcome.reason
        assert not (sandbox / "stage-semgrep").exists()


def test_semgrep_malformed_entry_takes_precedence_over_tool_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outcome, sandbox, _ = _run_payload(
        tmp_path,
        monkeypatch,
        entries=[_valid_entry(Path("STAGE_ROOT")), "not-a-dict"],
        errors=[{"message": "RAW_ERROR_MESSAGE_CANARY"}],
        returncode=1,
    )

    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "malformed_output"
    assert len(outcome.raw_findings) == 1
    assert "RAW_ERROR_MESSAGE_CANARY" not in repr(outcome)
    assert not (sandbox / "stage-semgrep").exists()


def test_semgrep_unexpected_exit_timeout_and_truncation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_project(tmp_path)
    _setup_runner(tmp_path, monkeypatch)
    sandbox = tmp_path.resolve() / "sandbox"
    stage_root = (sandbox / "stage-semgrep").resolve()

    def write_stdout_and_return(result: proc.ProcResult, *, include_entry: bool = True) -> Any:
        def fake_run(argv: list[str], **kwargs: Any) -> proc.ProcResult:
            del argv
            real_stage = Path(kwargs["cwd"])
            assert real_stage == stage_root
            entries = [_valid_entry(real_stage)] if include_entry else []
            return proc.ProcResult(
                returncode=result.returncode,
                stdout=_payload(real_stage, entries=entries, errors=[]),
                stderr=result.stderr,
                timed_out=result.timed_out,
                truncated=result.truncated,
            )

        return fake_run

    cases = [
        (_result(2), "unexpected_exit", 1),
        (_result(1, timed_out=True), "timeout", 1),
        (_result(0, truncated=True), "invalid_output", 1),
    ]
    for result, expected_code, expected_findings in cases:
        monkeypatch.setattr(proc, "run", write_stdout_and_return(result))
        outcome = semgrep.run(project, sandbox, offline=False)
        assert outcome.status is CheckStatus.FAILED
        assert outcome.reason_code == expected_code
        assert outcome.version == VERSION
        assert len(outcome.raw_findings) == expected_findings
        assert not (sandbox / "stage-semgrep").exists()

    # Failure precedence still holds even when stdout is missing/unusable.
    for result, expected_code in (
        (_result(2, "RAW_STDOUT_CANARY"), "unexpected_exit"),
        (_result(0, timed_out=True), "timeout"),
        (_result(0, truncated=True), "invalid_output"),
    ):
        monkeypatch.setattr(
            proc,
            "run",
            write_stdout_and_return(result, include_entry=False),
        )
        outcome = semgrep.run(project, sandbox, offline=False)
        assert outcome.status is CheckStatus.FAILED
        assert outcome.reason_code == expected_code
        assert outcome.raw_findings == []
        assert "RAW_STDOUT_CANARY" not in repr(outcome)
        assert not (sandbox / "stage-semgrep").exists()


@pytest.mark.parametrize(
    "stdout",
    [
        "",
        "   \n",
        "not json RAW_STDOUT_CANARY",
        "[]",
        '"string"',
        "1",
        "null",
        "{}",
        json.dumps({"results": []}),
        json.dumps({"errors": []}),
        json.dumps({"results": [], "errors": {}}),
        json.dumps({"results": {}, "errors": []}),
        json.dumps({"results": None, "errors": []}),
        json.dumps({"results": [], "errors": None}),
        json.dumps({"results": [], "errors": []}) + " trailing",
    ],
)
def test_semgrep_invalid_stdout_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stdout: str
) -> None:
    project = _make_project(tmp_path)
    _setup_runner(tmp_path, monkeypatch)
    sandbox = tmp_path.resolve() / "sandbox"
    _install_run(monkeypatch, result=_result(0, stdout, "RAW_STDERR_CANARY"))

    outcome = semgrep.run(project, sandbox, offline=False)

    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "invalid_output"
    assert outcome.version == VERSION
    assert outcome.raw_findings == []
    assert "RAW_STDOUT_CANARY" not in repr(outcome)
    assert "RAW_STDERR_CANARY" not in repr(outcome)
    assert not (sandbox / "stage-semgrep").exists()


_BAD_ENTRIES: list[object] = [
    "not-a-dict",
    [],
    None,
    _without("check_id"),
    _valid_entry(Path("STAGE_ROOT"), check_id=""),
    _valid_entry(Path("STAGE_ROOT"), check_id="bad/rule"),
    _valid_entry(Path("STAGE_ROOT"), check_id="bad rule"),
    _valid_entry(Path("STAGE_ROOT"), check_id="-bad"),
    _valid_entry(Path("STAGE_ROOT"), check_id=123),
    _valid_entry(Path("STAGE_ROOT"), check_id=None),
    _without("path"),
    _valid_entry(Path("STAGE_ROOT"), file_value="/etc/passwd"),
    _valid_entry(Path("STAGE_ROOT"), file_value="../outside.py"),
    _valid_entry(Path("STAGE_ROOT"), file_value="STAGE_ROOT/../outside.py"),
    _valid_entry(Path("STAGE_ROOT"), file_value="OUTSIDE_ROOT/outside.py"),
    _valid_entry(Path("STAGE_ROOT"), file_value="app.py\x00x"),
    _valid_entry(Path("STAGE_ROOT"), file_value=123),
    {**_valid_entry(Path("STAGE_ROOT")), "path": None},
    _without("start"),
    _valid_entry(Path("STAGE_ROOT"), start=None),
    _valid_entry(Path("STAGE_ROOT"), start="1"),
    _valid_entry(Path("STAGE_ROOT"), start=[]),
    _valid_entry(Path("STAGE_ROOT"), start={"col": 1}),
    _valid_entry(Path("STAGE_ROOT"), start={"line": 0}),
    _valid_entry(Path("STAGE_ROOT"), start={"line": -1}),
    _valid_entry(Path("STAGE_ROOT"), start={"line": True}),
    _valid_entry(Path("STAGE_ROOT"), start={"line": "1"}),
    _valid_entry(Path("STAGE_ROOT"), start={"line": 1.5}),
    _valid_entry(Path("STAGE_ROOT"), start={"line": None}),
    _valid_entry(Path("STAGE_ROOT"), start_line=2, end_line=1),
    _valid_entry(Path("STAGE_ROOT"), start_line=1, end_line=0),
    _valid_entry(Path("STAGE_ROOT"), start_line=1, end_line=True),
    _valid_entry(Path("STAGE_ROOT"), start_line=1, end_line="2"),
    _valid_entry(Path("STAGE_ROOT"), start_line=1, end_line=1.5),
    _valid_entry(Path("STAGE_ROOT"), start_line=1, end_line=None),
    _valid_entry(Path("STAGE_ROOT"), end=None),
    _valid_entry(Path("STAGE_ROOT"), end=1),
    _valid_entry(Path("STAGE_ROOT"), end="x"),
    _valid_entry(Path("STAGE_ROOT"), end=[]),
    _valid_entry(Path("STAGE_ROOT"), end={"col": 2}),
    _valid_entry(Path("STAGE_ROOT"), end={"line": 0}),
    _valid_entry(Path("STAGE_ROOT"), end={"line": True}),
    _valid_entry(Path("STAGE_ROOT"), end={"line": "2"}),
    _valid_entry(Path("STAGE_ROOT"), end={"line": 1.5}),
    _valid_entry(Path("STAGE_ROOT"), end={"line": None}),
]


@pytest.mark.parametrize("bad_entry", _BAD_ENTRIES)
def test_semgrep_malformed_entry_keeps_valid_findings_and_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_entry: object
) -> None:
    outcome, sandbox, _ = _run_payload(
        tmp_path,
        monkeypatch,
        entries=[_valid_entry(Path("STAGE_ROOT")), bad_entry],
        returncode=1,
    )

    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "malformed_output"
    assert outcome.version == VERSION
    assert [f.rule for f in outcome.raw_findings] == ["semgrep/vibecheck-py-verify-false"]
    finding = outcome.raw_findings[0]
    assert finding.file == "app.py"
    assert finding.line == 1
    assert finding.end_line == 2
    dumped = repr(outcome)
    for canary in (
        "RAW_MESSAGE_CANARY",
        "RAW_LINES_CANARY",
        "RAW_METADATA_CANARY",
        "RAW_FINGERPRINT_CANARY",
        "RAW_FIX_CANARY",
        "RAW_METAVAR_CANARY",
        "RAW_TOP_FINGERPRINT_CANARY",
        FAKE_AWS_KEY,
    ):
        assert canary not in dumped
    assert not (sandbox / "stage-semgrep").exists()


def test_semgrep_valid_entry_without_end_reports_none_end_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outcome, sandbox, _ = _run_payload(
        tmp_path,
        monkeypatch,
        entries=[_valid_entry(Path("STAGE_ROOT"), include_end=False)],
        returncode=1,
    )

    assert outcome.status is CheckStatus.RAN
    assert outcome.raw_findings[0].end_line is None
    assert outcome.raw_findings[0].line == 1
    assert not (sandbox / "stage-semgrep").exists()


# ---------------------------------------------------------------------------
# Exceptions and cleanup safety


@pytest.mark.parametrize(
    "exc",
    [
        OSError("RAW_EXCEPTION_CANARY spawn failed"),
        ValueError("RAW_EXCEPTION_CANARY bad argv"),
        RuntimeError("RAW_EXCEPTION_CANARY boom"),
    ],
)
def test_semgrep_proc_exception_is_tool_error_and_cleans_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exc: Exception
) -> None:
    project = _make_project(tmp_path)
    _setup_runner(tmp_path, monkeypatch)
    sandbox = tmp_path.resolve() / "sandbox"
    stage_root = (sandbox / "stage-semgrep").resolve()

    def fake_run(argv: list[str], **kwargs: Any) -> proc.ProcResult:
        del argv
        assert Path(kwargs["cwd"]) == stage_root
        raise exc

    monkeypatch.setattr(proc, "run", fake_run)

    outcome = semgrep.run(project, sandbox, offline=False)

    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "tool_error"
    assert outcome.version == VERSION
    assert outcome.raw_findings == []
    assert "RAW_EXCEPTION_CANARY" not in outcome.reason
    assert "RAW_EXCEPTION_CANARY" not in repr(outcome)
    assert not (sandbox / "stage-semgrep").exists()


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlink semantics")
def test_semgrep_stage_symlink_cleanup_does_not_delete_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_project(tmp_path)
    _setup_runner(tmp_path, monkeypatch)
    sandbox = tmp_path.resolve() / "sandbox"
    outside = tmp_path.resolve() / "outside-dir"
    _write(outside / "keep.txt", "keep\n")

    def fake_run(argv: list[str], **kwargs: Any) -> proc.ProcResult:
        del argv
        stage_root = Path(kwargs["cwd"])
        shutil.rmtree(stage_root)
        stage_root.symlink_to(outside, target_is_directory=True)
        return _result(0, json.dumps({"results": [], "errors": []}))

    monkeypatch.setattr(proc, "run", fake_run)

    outcome = semgrep.run(project, sandbox, offline=False)

    assert outcome.status is CheckStatus.RAN
    assert (outside / "keep.txt").read_text(encoding="utf-8") == "keep\n"
    assert not (sandbox / "stage-semgrep").exists()
    assert not (sandbox / "stage-semgrep").is_symlink()
