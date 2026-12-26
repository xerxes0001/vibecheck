"""CORE-safe tests for the Bandit runner."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

from vibecheck import proc
from vibecheck.detect import ProjectInfo, detect_project
from vibecheck.models import CheckStatus
from vibecheck.runners import bandit
from vibecheck.runners import base as runner_base

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "runners" / "bandit"
PREFIX = [sys.executable, "-I", "-m", "bandit"]


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _project(tmp_path: Path) -> ProjectInfo:
    project = tmp_path / "project"
    project.mkdir(parents=True, exist_ok=True)
    return detect_project(project)


def _fixture_text(name: str, project_root: Path) -> str:
    text = (FIXTURES / name).read_text(encoding="utf-8")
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


def _make_python_project(tmp_path: Path) -> ProjectInfo:
    project_dir = tmp_path / "project"
    _write(
        project_dir / "app.py",
        "import os\n"
        'DB_PASSWORD = "vibecheck-demo-password-123"\n'
        "x = 1\n"
        "cursor.execute('SELECT * FROM users WHERE name = ' + name)\n"
        "try:\n"
        "    risky()\n"
        "except Exception:\n"
        "    pass\n",
    )
    _write(
        project_dir / "settings.py",
        "requests.get(url, verify=False)\n",
    )
    _write(project_dir / "broken.py", "def broken(:\n")
    _write(project_dir / ".bandit", "[bandit]\nskips = ['*']\n")
    return detect_project(project_dir)


def _fake_resolve(
    monkeypatch: pytest.MonkeyPatch,
    captured: list[tuple[str, str, Path]] | None = None,
) -> None:
    def fake(module: str, executable_name: str, project_root: Path) -> tuple[list[str], str | None]:
        if captured is not None:
            captured.append((module, executable_name, project_root))
        return (list(PREFIX), "1.9.4")

    monkeypatch.setattr(runner_base, "resolve_python_tool", fake)


def _install_report_writer(
    monkeypatch: pytest.MonkeyPatch,
    report_text: str,
    *,
    result: proc.ProcResult | None = None,
) -> None:
    def fake_run(argv: list[str], **kwargs: Any) -> proc.ProcResult:
        output_index = argv.index("-o") + 1
        Path(argv[output_index]).write_text(report_text, encoding="utf-8")
        return result or _result(0)

    monkeypatch.setattr(proc, "run", fake_run)


# ---------------------------------------------------------------------------
# Constants and simple skip paths


def test_bandit_constants_exact() -> None:
    assert bandit.TOOL_ID == "bandit"
    assert bandit.BANDIT_TESTS == (
        "B102,B103,B104,B105,B106,B107,B108,B110,B112,B301,B302,B303,"
        "B307,B311,B314,B501,B601,B602,B605,B607,B608,B611,B701"
    )
    assert bandit.BANDIT_TEST_IDS == tuple(bandit.BANDIT_TESTS.split(","))
    assert len(bandit.BANDIT_TEST_IDS) == 23
    assert bandit.BANDIT_EXCLUDES == (
        ".git,.svn,.hg,.venv,venv,node_modules,dist,build,.tox,.eggs,__pycache__,*.egg"
    )
    assert bandit.BANDIT_INI_PATH.is_absolute()
    assert bandit.BANDIT_INI_PATH.is_file()
    assert bandit.BANDIT_INI_PATH.as_posix().endswith("src/vibecheck/rules/bandit.ini")


def test_bandit_not_applicable_without_python_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _project(tmp_path)
    _write(project.root / "app.js", "console.log('x');\n")

    def fail(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("must not resolve or spawn")

    monkeypatch.setattr(runner_base, "resolve_python_tool", fail)
    monkeypatch.setattr(proc, "run", fail)

    outcome = bandit.run(project, tmp_path / "sandbox", offline=False)

    assert outcome.tool == "bandit"
    assert outcome.status is CheckStatus.NOT_APPLICABLE
    assert outcome.reason_code == "no_python_files"
    assert outcome.raw_findings == []
    assert not (tmp_path / "sandbox").exists()


def test_bandit_missing_tool_skips_without_spawn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_python_project(tmp_path)
    monkeypatch.setattr(runner_base, "resolve_python_tool", lambda *args: None)
    monkeypatch.setattr(
        proc,
        "run",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("must not spawn")),
    )

    outcome = bandit.run(project, tmp_path / "sandbox", offline=False)

    assert outcome.status is CheckStatus.SKIPPED
    assert outcome.reason_code == "tool_missing"
    assert outcome.version is None
    assert outcome.raw_findings == []
    assert not (tmp_path / "sandbox").exists()


def test_bandit_resolver_exception_is_tool_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_python_project(tmp_path)

    def exploding(module: str, executable_name: str, root: Path) -> tuple[list[str], str | None]:
        raise RuntimeError("RAW_CANARY resolver failed")

    monkeypatch.setattr(runner_base, "resolve_python_tool", exploding)
    monkeypatch.setattr(
        proc,
        "run",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("must not spawn")),
    )

    outcome = bandit.run(project, tmp_path / "sandbox", offline=False)

    assert outcome.status is CheckStatus.SKIPPED
    assert outcome.reason_code == "tool_missing"
    assert "RAW_CANARY" not in outcome.reason


# ---------------------------------------------------------------------------
# Exact command, report handling and parsing


def test_bandit_exact_command_and_parses_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_python_project(tmp_path)
    sandbox = tmp_path / "sandbox"
    resolved_calls: list[tuple[str, str, Path]] = []
    _fake_resolve(monkeypatch, resolved_calls)
    calls: list[dict[str, Any]] = []
    payload = _fixture_text("findings.json", project.root)
    report_holder: list[Path] = []

    def fake_run(argv: list[str], **kwargs: Any) -> proc.ProcResult:
        calls.append({"argv": list(argv), **kwargs})
        report_path = Path(argv[argv.index("-o") + 1])
        report_holder.append(report_path)
        report_path.write_text(payload, encoding="utf-8")
        return _result(1, "RAW_STDOUT_CANARY", "RAW_STDERR_CANARY")

    monkeypatch.setattr(proc, "run", fake_run)
    monkeypatch.setenv("PIP_INDEX_URL", "https://evil.example/simple")

    outcome = bandit.run(project, sandbox, offline=True)

    assert resolved_calls == [("bandit", "bandit", project.root)]
    assert outcome.tool == "bandit"
    assert outcome.status is CheckStatus.RAN
    assert outcome.version == "1.9.4"
    assert outcome.reason_code == ""
    assert len(calls) == 1
    call = calls[0]
    report_path = sandbox / "bandit.json"
    assert report_holder == [report_path]
    assert call["argv"] == [
        *PREFIX,
        "-r",
        str(project.root),
        "-x",
        bandit.BANDIT_EXCLUDES,
        "-f",
        "json",
        "-o",
        str(report_path),
        "-n",
        "0",
        "--ini",
        str(bandit.BANDIT_INI_PATH),
        "--ignore-nosec",
        "-t",
        bandit.BANDIT_TESTS,
    ]
    assert str(project.root / ".bandit") not in call["argv"]
    assert Path(call["cwd"]) == sandbox
    assert call["timeout"] == 60
    env = call["env"]
    assert env["HOME"] == str(sandbox / "home")
    assert env["TMPDIR"] == str(sandbox / "tmp")
    assert env["NO_COLOR"] == "1"
    assert env["PYTHONIOENCODING"] == "utf-8"
    assert "PIP_INDEX_URL" not in env
    assert not report_path.exists()

    assert [(f.rule, f.file, f.line, f.end_line) for f in outcome.raw_findings] == [
        ("bandit/B105", "app.py", 2, 2),
        ("bandit/B608", "app.py", 4, 5),
        ("bandit/B501", "settings.py", 1, 1),
    ]
    assert [f.metadata["tool_confidence"] for f in outcome.raw_findings] == [
        "HIGH",
        "MEDIUM",
        "HIGH",
    ]
    for finding in outcome.raw_findings:
        assert finding.tool == "bandit"
        assert finding.metadata.keys() == {"tool_confidence"}
    first_snippet = outcome.raw_findings[0].snippet
    assert "vibecheck-demo-password-123" not in first_snippet
    assert "[REDACTED]" in first_snippet
    assert outcome.raw_findings[1].snippet.startswith("cursor.execute(")
    assert outcome.raw_findings[2].snippet == "requests.get(url, verify=False)"
    dumped = repr(outcome)
    for canary in (
        "RAW_MESSAGE_CANARY",
        "RAW_CODE_CANARY",
        "RAW_STDOUT_CANARY",
        "RAW_STDERR_CANARY",
        "bandit.readthedocs.io",
        "cwe.mitre.org",
    ):
        assert canary not in dumped


@pytest.mark.parametrize("returncode", [0, 1])
def test_bandit_clean_exit_zero_and_one_are_ran(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, returncode: int
) -> None:
    project = _make_python_project(tmp_path)
    sandbox = tmp_path / "sandbox"
    _fake_resolve(monkeypatch)
    payload = _fixture_text("clean.json", project.root)
    _install_report_writer(monkeypatch, payload, result=_result(returncode))

    outcome = bandit.run(project, sandbox, offline=False)

    assert outcome.status is CheckStatus.RAN
    assert outcome.raw_findings == []
    assert not (sandbox / "bandit.json").exists()


def test_bandit_errors_field_fails_and_keeps_valid_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_python_project(tmp_path)
    sandbox = tmp_path / "sandbox"
    _fake_resolve(monkeypatch)
    payload = _fixture_text("errors.json", project.root)
    _install_report_writer(monkeypatch, payload, result=_result(0))

    outcome = bandit.run(project, sandbox, offline=False)

    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "tool_errors"
    assert [f.rule for f in outcome.raw_findings] == ["bandit/B110"]
    assert outcome.raw_findings[0].line == 5
    assert outcome.raw_findings[0].end_line == 7
    assert "RAW_ERROR_CANARY" not in repr(outcome)
    assert "RAW_MESSAGE_CANARY" not in repr(outcome)
    assert not (sandbox / "bandit.json").exists()


@pytest.mark.parametrize(
    "bad_entry",
    [
        "not-a-dict",
        {"test_id": "B105", "line_number": 1, "issue_confidence": "HIGH"},
        {
            "filename": "/etc/passwd",
            "test_id": "B105",
            "line_number": 1,
            "issue_confidence": "HIGH",
        },
        {
            "filename": "PROJECT_ROOT/../out.py",
            "test_id": "B105",
            "line_number": 1,
            "issue_confidence": "HIGH",
        },
        {
            "filename": "PROJECT_ROOT/app.py",
            "test_id": "B105;rm",
            "line_number": 1,
            "issue_confidence": "HIGH",
        },
        {
            "filename": "PROJECT_ROOT/app.py",
            "test_id": "",
            "line_number": 1,
            "issue_confidence": "HIGH",
        },
        {
            "filename": "PROJECT_ROOT/app.py",
            "test_id": "B105",
            "line_number": 0,
            "issue_confidence": "HIGH",
        },
        {
            "filename": "PROJECT_ROOT/app.py",
            "test_id": "B105",
            "line_number": True,
            "issue_confidence": "HIGH",
        },
        {
            "filename": "PROJECT_ROOT/app.py",
            "test_id": "B105",
            "line_number": 1,
        },
        {
            "filename": "PROJECT_ROOT/app.py",
            "test_id": "B105",
            "line_number": 1,
            "issue_confidence": "   ",
        },
        {
            "filename": "PROJECT_ROOT/app.py",
            "test_id": "B105",
            "line_number": 1,
            "issue_confidence": 1,
        },
    ],
)
def test_bandit_malformed_result_keeps_valid_and_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_entry: object
) -> None:
    project = _make_python_project(tmp_path)
    sandbox = tmp_path / "sandbox"
    _fake_resolve(monkeypatch)
    if isinstance(bad_entry, dict):
        bad_entry = json.loads(json.dumps(bad_entry).replace("PROJECT_ROOT", str(project.root)))
    payload = json.dumps(
        {
            "errors": [],
            "results": [
                {
                    "filename": str(project.root / "app.py"),
                    "test_id": "B105",
                    "line_number": 2,
                    "issue_confidence": "HIGH",
                    "code": "RAW_CODE_CANARY",
                },
                bad_entry,
            ],
        }
    )
    _install_report_writer(monkeypatch, payload, result=_result(1))

    outcome = bandit.run(project, sandbox, offline=False)

    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "malformed_output"
    assert [f.rule for f in outcome.raw_findings] == ["bandit/B105"]
    assert "RAW_CODE_CANARY" not in repr(outcome)


@pytest.mark.parametrize(
    "report_text",
    [
        "",
        "not json",
        "[]",
        '"string"',
        json.dumps({"results": []}),
        json.dumps({"errors": []}),
        json.dumps({"results": {}, "errors": []}),
        json.dumps({"results": [], "errors": {}}),
    ],
)
def test_bandit_invalid_report_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, report_text: str
) -> None:
    project = _make_python_project(tmp_path)
    sandbox = tmp_path / "sandbox"
    _fake_resolve(monkeypatch)
    _install_report_writer(monkeypatch, report_text, result=_result(0))

    outcome = bandit.run(project, sandbox, offline=False)

    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "invalid_output"
    assert outcome.raw_findings == []
    assert not (sandbox / "bandit.json").exists()


def test_bandit_missing_report_and_unexpected_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_python_project(tmp_path)
    sandbox = tmp_path / "sandbox"
    _fake_resolve(monkeypatch)

    monkeypatch.setattr(proc, "run", lambda argv, **kwargs: _result(0))
    outcome = bandit.run(project, sandbox, offline=False)
    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "missing_output"
    assert outcome.raw_findings == []

    monkeypatch.setattr(proc, "run", lambda argv, **kwargs: _result(2))
    outcome = bandit.run(project, sandbox, offline=False)
    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "unexpected_exit"

    payload = _fixture_text("findings.json", project.root)

    def fake_run(argv: list[str], **kwargs: Any) -> proc.ProcResult:
        Path(argv[argv.index("-o") + 1]).write_text(payload, encoding="utf-8")
        return _result(2)

    monkeypatch.setattr(proc, "run", fake_run)
    outcome = bandit.run(project, sandbox, offline=False)
    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "unexpected_exit"
    assert len(outcome.raw_findings) == 3
    assert not (sandbox / "bandit.json").exists()


def test_bandit_timeout_and_truncation_preserve_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_python_project(tmp_path)
    sandbox = tmp_path / "sandbox"
    _fake_resolve(monkeypatch)
    payload = _fixture_text("findings.json", project.root)

    _install_report_writer(
        monkeypatch,
        payload,
        result=_result(1, timed_out=True),
    )
    outcome = bandit.run(project, sandbox, offline=False)
    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "timeout"
    assert len(outcome.raw_findings) == 3

    _install_report_writer(
        monkeypatch,
        payload,
        result=_result(1, truncated=True),
    )
    outcome = bandit.run(project, sandbox, offline=False)
    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "invalid_output"
    assert len(outcome.raw_findings) == 3

    monkeypatch.setattr(proc, "run", lambda argv, **kwargs: _result(0, timed_out=True))
    outcome = bandit.run(project, sandbox, offline=False)
    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "timeout"


def test_bandit_report_size_cap_and_deletion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_python_project(tmp_path)
    sandbox = tmp_path / "sandbox"
    _fake_resolve(monkeypatch)
    _install_report_writer(
        monkeypatch,
        json.dumps({"results": [], "errors": []}),
        result=_result(0),
    )
    monkeypatch.setattr(bandit, "_REPORT_MAX_BYTES", 5)

    outcome = bandit.run(project, sandbox, offline=False)

    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "missing_output"
    assert not (sandbox / "bandit.json").exists()


def test_bandit_preexisting_report_is_discarded_before_run_and_on_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_python_project(tmp_path)
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    _fake_resolve(monkeypatch)

    stale = json.dumps(
        {
            "errors": [],
            "results": [
                {
                    "filename": str(project.root / "app.py"),
                    "test_id": "B105",
                    "line_number": 2,
                    "issue_confidence": "HIGH",
                }
            ],
        }
    )
    (sandbox / "bandit.json").write_text(stale, encoding="utf-8")

    def no_report(argv: list[str], **kwargs: Any) -> proc.ProcResult:
        assert not (sandbox / "bandit.json").exists()
        return _result(0)

    monkeypatch.setattr(proc, "run", no_report)
    outcome = bandit.run(project, sandbox, offline=False)
    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "missing_output"
    assert outcome.raw_findings == []

    (sandbox / "bandit.json").write_text(stale, encoding="utf-8")

    def failing_run(argv: list[str], **kwargs: Any) -> proc.ProcResult:
        (sandbox / "bandit.json").write_text(stale, encoding="utf-8")
        raise OSError("RAW_EXCEPTION_CANARY spawn failed")

    monkeypatch.setattr(proc, "run", failing_run)
    outcome = bandit.run(project, sandbox, offline=False)
    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "tool_error"
    assert outcome.version == "1.9.4"
    assert outcome.raw_findings == []
    assert "RAW_EXCEPTION_CANARY" not in outcome.reason
    assert not (sandbox / "bandit.json").exists()


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlink semantics")
def test_bandit_rejects_symlink_report_without_reading_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_python_project(tmp_path)
    sandbox = tmp_path / "sandbox"
    _fake_resolve(monkeypatch)
    outside = tmp_path / "outside.json"
    payload = _fixture_text("findings.json", project.root)
    outside.write_text(payload, encoding="utf-8")

    def fake_run(argv: list[str], **kwargs: Any) -> proc.ProcResult:
        link = Path(argv[argv.index("-o") + 1])
        link.symlink_to(outside)
        return _result(1)

    monkeypatch.setattr(proc, "run", fake_run)

    outcome = bandit.run(project, sandbox, offline=False)

    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "missing_output"
    assert outcome.raw_findings == []
    assert not (sandbox / "bandit.json").exists()
    assert outside.exists()


@pytest.mark.parametrize("exc", [OSError("fail"), ValueError("bad"), RuntimeError("boom")])
def test_bandit_proc_exception_is_tool_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exc: Exception
) -> None:
    project = _make_python_project(tmp_path)
    _fake_resolve(monkeypatch)

    def fake_run(argv: list[str], **kwargs: Any) -> proc.ProcResult:
        raise exc

    monkeypatch.setattr(proc, "run", fake_run)

    outcome = bandit.run(project, tmp_path / "sandbox", offline=False)

    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "tool_error"
    assert outcome.version == "1.9.4"
    assert outcome.raw_findings == []
    assert str(exc) not in outcome.reason


def test_bandit_line_range_fallbacks_and_confidence_sanitized(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_python_project(tmp_path)
    sandbox = tmp_path / "sandbox"
    _fake_resolve(monkeypatch)
    payload = json.dumps(
        {
            "errors": [],
            "results": [
                {
                    "filename": str(project.root / "app.py"),
                    "test_id": "B105",
                    "line_number": 2,
                    "line_range": [2, "bad"],
                    "issue_confidence": "  high\x1b[31m  ",
                },
                {
                    "filename": str(project.root / "app.py"),
                    "test_id": "B608",
                    "line_number": 2,
                    "line_range": [],
                    "issue_confidence": "low",
                },
            ],
        }
    )
    _install_report_writer(monkeypatch, payload, result=_result(1))

    outcome = bandit.run(project, sandbox, offline=False)

    assert outcome.status is CheckStatus.RAN
    assert outcome.raw_findings[0].end_line is None
    assert outcome.raw_findings[0].metadata["tool_confidence"] == "HIGH"
    assert outcome.raw_findings[1].end_line is None
    assert outcome.raw_findings[1].metadata["tool_confidence"] == "LOW"
