"""Tests for the VibeCheck command-line interface."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

import vibecheck
import vibecheck.scan as scan_module
from vibecheck import tools
from vibecheck.cli import main
from vibecheck.detect import ProjectInfo
from vibecheck.models import CheckStatus
from vibecheck.runners.base import RawFinding, RunnerOutcome

ALL_SCAN_FLAGS = [
    "--no-ai",
    "--json",
    "--offline",
    "--output",
    "--ollama-model",
    "--verbose",
]

EXPECTED_TOOL_ORDER = [
    "ruff",
    "bandit",
    "pip-audit",
    "eslint",
    "npm-audit",
    "semgrep",
    "gitleaks",
    *[f"own/C{index}" for index in range(1, 10)],
]


def tree_snapshot(root: Path) -> tuple[list[str], list[tuple[str, str]]]:
    dirs = sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_dir())
    files = sorted(
        (p.relative_to(root).as_posix(), hashlib.sha256(p.read_bytes()).hexdigest())
        for p in root.rglob("*")
        if p.is_file()
    )
    return dirs, files


def smoke_env(tmp_path: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    for key in (
        "SYSTEMROOT",
        "WINDIR",
        "HOME",
        "USERPROFILE",
        "LANG",
        "LC_ALL",
        "TEMP",
        "TMP",
        "TMPDIR",
    ):
        if key in os.environ:
            env[key] = os.environ[key]
    src_dir = str(Path(vibecheck.__file__).resolve().parent.parent)
    existing = os.environ.get("PYTHONPATH", "")
    env["PYTHONPATH"] = src_dir + (os.pathsep + existing if existing else "")
    env["PYTHONIOENCODING"] = "utf-8"
    empty_bin = tmp_path / "empty-bin"
    empty_bin.mkdir(exist_ok=True)
    env["PATH"] = str(empty_bin)
    return env


def run_module(tmp_path: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "vibecheck", *args],
        cwd=tmp_path,
        env=smoke_env(tmp_path),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=False,
    )


def make_project(
    root: Path,
    *,
    has_javascript: bool = False,
    warnings: tuple[str, ...] = (),
) -> ProjectInfo:
    return ProjectInfo(
        root=root.resolve(),
        languages=("python", "javascript") if has_javascript else ("python",),
        python_files=("main.py",),
        javascript_files=("app.js",) if has_javascript else (),
        has_python=True,
        has_javascript=has_javascript,
        root_files=("main.py",),
        warnings=warnings,
    )


def missing_scanner_outcome(tool: str) -> RunnerOutcome:
    return RunnerOutcome(
        tool=tool,
        status=CheckStatus.SKIPPED,
        reason_code="tool_missing",
        reason=f"{tool.capitalize()} is not installed.",
    )


def default_outcomes(*, offline: bool) -> list[RunnerOutcome]:
    if offline:
        pip_audit = RunnerOutcome(
            tool="pip-audit",
            status=CheckStatus.SKIPPED,
            reason_code="offline",
            reason=(
                "Skipped because --offline is on; pip-audit needs internet access "
                "to look up known vulnerabilities."
            ),
        )
    else:
        pip_audit = RunnerOutcome(tool="pip-audit", status=CheckStatus.RAN, version="2.10.1")
    return [
        RunnerOutcome(tool="ruff", status=CheckStatus.RAN, version="0.17.8"),
        RunnerOutcome(
            tool="bandit",
            status=CheckStatus.SKIPPED,
            reason_code="tool_missing",
            reason="Bandit is not installed.",
        ),
        pip_audit,
        missing_scanner_outcome("semgrep"),
        missing_scanner_outcome("gitleaks"),
    ]


def install_fake_scan(
    monkeypatch: pytest.MonkeyPatch,
    *,
    has_javascript: bool = False,
    outcomes: Any = None,
    project_warnings: tuple[str, ...] = (),
    detect_exc: BaseException | None = None,
    run_exc: BaseException | None = None,
    sandbox_records: list[Path] | None = None,
) -> dict[str, list[Any]]:
    calls: dict[str, list[Any]] = {"detect": [], "run": []}

    def fake_detect(root: Path) -> ProjectInfo:
        calls["detect"].append(root)
        if detect_exc is not None:
            raise detect_exc
        return make_project(root, has_javascript=has_javascript, warnings=project_warnings)

    def fake_run_scanners(
        project: ProjectInfo, sandbox: Path, *, offline: bool
    ) -> list[RunnerOutcome]:
        calls["run"].append((project, Path(sandbox), offline))
        if sandbox_records is not None:
            sandbox_records.append(Path(sandbox))
        if run_exc is not None:
            raise run_exc
        if callable(outcomes):
            return outcomes(project, Path(sandbox), offline)
        if outcomes is not None:
            return list(outcomes)
        return default_outcomes(offline=offline)

    monkeypatch.setattr(scan_module, "detect_project", fake_detect)
    monkeypatch.setattr(scan_module, "run_scanners", fake_run_scanners)
    return calls


def make_project_dir(tmp_path: Path, name: str = "my-project", *, javascript: bool = False) -> Path:
    project = tmp_path / name
    project.mkdir()
    (project / "main.py").write_text("print('hello')\n", encoding="utf-8")
    if javascript:
        (project / "app.js").write_text("console.log('hi');\n", encoding="utf-8")
    (project / "README.md").write_text("# demo\n", encoding="utf-8")
    return project


def test_version_flag_prints_version_and_exits_zero(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    captured = capsys.readouterr()
    assert captured.out == "vibecheck 0.1.0\n"
    assert captured.err == ""


def test_help_lists_scan_and_doctor(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--help"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    assert "usage: vibecheck" in out
    assert "scan" in out
    assert "doctor" in out
    assert "not implemented" not in out.lower()


def test_scan_help_lists_all_flags_without_stub_wording(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["scan", "--help"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    for flag in ALL_SCAN_FLAGS:
        assert flag in out
    assert "not implemented" not in out.lower()


def test_no_arguments_exits_two(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main([])
    assert excinfo.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "usage: vibecheck" in captured.err


def test_unknown_subcommand_exits_two(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["frobnicate"])
    assert excinfo.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "usage: vibecheck" in captured.err
    assert "frobnicate" in captured.err


def test_scan_writes_report_and_json_with_all_flags(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    project = make_project_dir(tmp_path)
    output_dir = tmp_path / "out"
    sandboxes: list[Path] = []
    calls = install_fake_scan(monkeypatch, sandbox_records=sandboxes)
    before = tree_snapshot(project)

    rc = main(
        [
            "scan",
            str(project),
            "--no-ai",
            "--json",
            "--offline",
            "--output",
            str(output_dir),
            "--ollama-model",
            "llama3.1",
            "--verbose",
        ]
    )

    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    out = captured.out
    assert out.startswith("VibeCheck 0.1.0 - scan report\n")
    assert "Project: my-project\n" in out
    assert "Mode: Offline; explanations: Templates only (local AI disabled)" in out
    assert "Ruff" in out
    assert "Bandit" in out
    assert "pip-audit" in out
    assert "ran" in out and "skipped" in out and "not needed" in out
    assert "Bandit is not installed." in out
    assert "Skipped because --offline is on" in out
    assert "No JavaScript or TypeScript project files were found." in out
    assert "13 checks did not run — this report does not cover everything." in out
    assert f"Output folder: {output_dir.resolve()}" in out
    json_path = output_dir.resolve() / "findings.json"
    assert f"JSON report: {json_path}" in out

    assert output_dir.is_dir()
    assert json_path.is_file()
    assert not (output_dir / "report.html").exists()
    assert tree_snapshot(project) == before

    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert set(payload) == {
        "schema_version",
        "vibecheck_version",
        "generated_at",
        "scanned_folder",
        "modes",
        "summary",
        "checks",
        "findings",
        "warnings",
    }
    assert payload["schema_version"] == "1"
    assert payload["vibecheck_version"] == "0.1.0"
    assert payload["scanned_folder"] == "my-project"
    assert payload["modes"] == {"offline": True, "no_ai": True}
    assert payload["findings"] == []
    assert payload["warnings"] == []
    assert payload["summary"] == {
        "complete": False,
        "total": 0,
        "fix_now": 0,
        "fix_soon": 0,
        "minor": 0,
        "possible": 0,
        "checks": {
            "ran": 1,
            "skipped": 13,
            "failed": 0,
            "not_applicable": 2,
            "not_run": 13,
        },
    }
    checks = {check["tool"]: check for check in payload["checks"]}
    assert [check["tool"] for check in payload["checks"]] == EXPECTED_TOOL_ORDER
    assert checks["ruff"]["status"] == "ran"
    assert checks["ruff"]["version"] == "0.17.8"
    assert checks["bandit"]["status"] == "skipped"
    assert checks["bandit"]["reason_code"] == "tool_missing"
    assert checks["pip-audit"]["status"] == "skipped"
    assert checks["pip-audit"]["reason_code"] == "offline"
    for js_tool in ("eslint", "npm-audit"):
        assert checks[js_tool]["status"] == "not_applicable"
        assert checks[js_tool]["reason_code"] == "no_javascript"
        assert checks[js_tool]["reason"] == (
            "No JavaScript or TypeScript project files were found."
        )
    for scanner in ("semgrep", "gitleaks"):
        assert checks[scanner]["status"] == "skipped"
        assert checks[scanner]["reason_code"] == "tool_missing"
        assert checks[scanner]["reason"]
    for index in range(1, 10):
        check = checks[f"own/C{index}"]
        assert check["kind"] == "check"
        assert check["status"] == "skipped"
        assert check["reason_code"] == "not_implemented_yet"
        assert check["reason"] == "This VibeCheck check is not available in this build yet."

    assert str(project.resolve()) not in json_path.read_text(encoding="utf-8")
    assert calls["detect"] == [project.resolve()]
    assert len(calls["run"]) == 1
    assert calls["run"][0][2] is True
    assert len(sandboxes) == 1
    assert not sandboxes[0].exists()
    assert not any(p.name.startswith("vibecheck-sandbox-") for p in tmp_path.iterdir())


def test_scan_default_output_is_sibling_with_collision_suffix(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    project = make_project_dir(tmp_path)
    install_fake_scan(monkeypatch)
    monkeypatch.setattr(scan_module, "_timestamp", lambda: "20260102-030405")
    (tmp_path / "my-project-vibecheck-20260102-030405").mkdir()
    (tmp_path / "my-project-vibecheck-20260102-030405-2").mkdir()
    before = tree_snapshot(project)

    rc = main(["scan", str(project), "--no-ai"])

    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    expected = (tmp_path / "my-project-vibecheck-20260102-030405-3").resolve()
    assert expected.is_dir()
    assert list(expected.iterdir()) == []
    assert f"Output folder: {expected}" in captured.out
    assert "JSON report:" not in captured.out
    assert tree_snapshot(project) == before


def test_scan_output_inside_project_rejected_exit_two_and_creates_nothing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    project = make_project_dir(tmp_path)
    output_dir = project / "report-out"
    calls = install_fake_scan(monkeypatch)
    before = tree_snapshot(tmp_path)

    rc = main(["scan", str(project), "--output", str(output_dir)])

    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert "inside the scanned folder" in captured.err
    assert not output_dir.exists()
    assert tree_snapshot(tmp_path) == before
    assert calls["detect"] == []
    assert calls["run"] == []


def test_scan_output_equal_to_scanned_folder_rejected_exit_two(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    project = make_project_dir(tmp_path)
    calls = install_fake_scan(monkeypatch)
    before = tree_snapshot(tmp_path)

    rc = main(["scan", str(project), "--output", str(project)])

    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert "inside the scanned folder" in captured.err
    assert tree_snapshot(tmp_path) == before
    assert calls["detect"] == []


def test_scan_output_existing_file_rejected_exit_two(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    project = make_project_dir(tmp_path)
    output_path = tmp_path / "not-a-folder.txt"
    output_path.write_text("keep me", encoding="utf-8")
    calls = install_fake_scan(monkeypatch)
    before = tree_snapshot(tmp_path)

    rc = main(["scan", str(project), "--output", str(output_path)])

    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert "not a folder" in captured.err
    assert output_path.read_text(encoding="utf-8") == "keep me"
    assert tree_snapshot(tmp_path) == before
    assert calls["detect"] == []


@pytest.mark.parametrize(
    ("kind", "expected_message"),
    [
        ("missing", "does not exist"),
        ("not_dir", "not a directory"),
        ("unresolvable", "could not be resolved safely"),
    ],
)
def test_scan_bad_folders_exit_two(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    kind: str,
    expected_message: str,
) -> None:
    install_fake_scan(monkeypatch)
    if kind == "missing":
        folder = tmp_path / "does-not-exist"
    elif kind == "not_dir":
        folder = tmp_path / "plain-file.txt"
        folder.write_text("data", encoding="utf-8")
    else:
        parent_file = tmp_path / "parent-file.txt"
        parent_file.write_text("data", encoding="utf-8")
        folder = parent_file / "child"
    before = tree_snapshot(tmp_path)

    rc = main(["scan", str(folder)])

    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert expected_message in captured.err.lower()
    assert "Traceback" not in captured.err
    assert tree_snapshot(tmp_path) == before


def test_scan_existing_output_dir_overwrites_json_and_creates_no_report_html(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    project = make_project_dir(tmp_path)
    output_dir = tmp_path / "existing-out"
    output_dir.mkdir()
    (output_dir / "findings.json").write_text("stale", encoding="utf-8")
    install_fake_scan(monkeypatch)

    rc = main(["scan", str(project), "--json", "--offline", "--output", str(output_dir)])

    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    assert not (output_dir / "report.html").exists()
    payload = json.loads((output_dir / "findings.json").read_text(encoding="utf-8"))
    assert payload["scanned_folder"] == "my-project"

    nested = tmp_path / "new-parent" / "nested-out"
    rc2 = main(["scan", str(project), "--json", "--offline", "--output", str(nested)])
    capsys.readouterr()
    assert rc2 == 0
    assert (nested / "findings.json").is_file()


def test_scan_findings_exit_zero_and_are_masked_in_terminal_and_json(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    secret = "vibecheck-demo-password-123"
    project = make_project_dir(tmp_path)
    outcomes = [
        RunnerOutcome(
            tool="ruff",
            status=CheckStatus.RAN,
            version="0.17.8",
            raw_findings=[
                RawFinding(
                    tool="ruff",
                    rule="ruff/F821",
                    file="main.py",
                    line=1,
                    snippet=f'DB_PASSWORD = "{secret}"',
                )
            ],
        ),
        RunnerOutcome(tool="bandit", status=CheckStatus.RAN, version="1.9.4"),
        RunnerOutcome(tool="pip-audit", status=CheckStatus.RAN, version="2.10.1"),
        missing_scanner_outcome("semgrep"),
        missing_scanner_outcome("gitleaks"),
    ]
    install_fake_scan(monkeypatch, outcomes=outcomes)
    output_dir = tmp_path / "out"

    rc = main(["scan", str(project), "--json", "--output", str(output_dir)])

    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    assert "[Fix now]" in captured.out
    assert "Name used before it is defined" in captured.out
    assert "Rule: ruff/F821" in captured.out
    assert "main.py:1" in captured.out
    assert secret not in captured.out
    assert "11 checks did not run — this report does not cover everything." in captured.out

    json_text = (output_dir / "findings.json").read_text(encoding="utf-8")
    assert secret not in json_text
    payload = json.loads(json_text)
    assert payload["summary"]["total"] == 1
    assert payload["summary"]["fix_now"] == 1
    assert payload["summary"]["complete"] is False
    finding = payload["findings"][0]
    assert finding["rule"] == "ruff/F821"
    assert finding["severity"] == "fix_now"
    assert finding["confidence"] == "high"
    assert finding["file"] == "main.py"
    assert finding["line"] == 1
    assert finding["id"].startswith("vc-")
    assert secret not in finding["snippet"]
    assert "[REDACTED]" in finding["snippet"]
    assert finding["fix_prompt"].startswith("In main.py near line 1,")
    assert finding["explanation_source"] == "template"
    checks = {check["tool"]: check for check in payload["checks"]}
    assert [f["id"] for f in checks["ruff"]["findings"]] == [finding["id"]]


def test_scan_js_project_marks_js_checks_skipped_not_implemented(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    project = make_project_dir(tmp_path, javascript=True)
    install_fake_scan(monkeypatch, has_javascript=True)
    output_dir = tmp_path / "out"

    rc = main(["scan", str(project), "--json", "--output", str(output_dir)])

    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    assert "No JavaScript or TypeScript project files were found." not in captured.out
    payload = json.loads((output_dir / "findings.json").read_text(encoding="utf-8"))
    checks = {check["tool"]: check for check in payload["checks"]}
    for tool in ("eslint", "npm-audit"):
        assert checks[tool]["status"] == "skipped"
        assert checks[tool]["reason_code"] == "not_implemented_yet"
        assert checks[tool]["reason"]
    assert payload["summary"]["complete"] is False
    # ruff and pip-audit ran; bandit, Semgrep, Gitleaks, both JS placeholders,
    # and all 9 own checks were skipped.
    assert payload["summary"]["checks"]["ran"] == 2
    assert payload["summary"]["checks"]["skipped"] == 14
    assert "14 checks did not run — this report does not cover everything." in captured.out
    for scanner in ("semgrep", "gitleaks"):
        assert checks[scanner]["status"] == "skipped"
        assert checks[scanner]["reason_code"] == "tool_missing"
        assert checks[scanner]["reason"]


def test_scan_assembles_scanner_and_own_order_with_out_of_order_runner_outcomes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    project = make_project_dir(tmp_path)
    outcomes = list(reversed(default_outcomes(offline=False)))
    outcomes.append(
        RunnerOutcome(
            tool="ruff",
            status=CheckStatus.SKIPPED,
            reason_code="tool_missing",
            reason="Duplicate Ruff outcome must be ignored.",
        )
    )
    install_fake_scan(monkeypatch, outcomes=outcomes)
    output_dir = tmp_path / "out"

    rc = main(["scan", str(project), "--no-ai", "--json", "--output", str(output_dir)])

    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    payload = json.loads((output_dir / "findings.json").read_text(encoding="utf-8"))
    checks = payload["checks"]
    assert [check["tool"] for check in checks] == EXPECTED_TOOL_ORDER
    assert len(checks) == 16
    by_tool = {check["tool"]: check for check in checks}
    assert by_tool["ruff"]["status"] == "ran"
    assert by_tool["ruff"]["version"] == "0.17.8"
    assert by_tool["semgrep"]["status"] == "skipped"
    assert by_tool["semgrep"]["reason_code"] == "tool_missing"
    assert by_tool["gitleaks"]["status"] == "skipped"
    assert by_tool["gitleaks"]["reason_code"] == "tool_missing"
    for index in range(1, 10):
        own = by_tool[f"own/C{index}"]
        assert own["kind"] == "check"
        assert own["status"] == "skipped"
        assert own["reason_code"] == "not_implemented_yet"


def test_scan_missing_runner_outcome_is_failed_runner_error_not_clean(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    project = make_project_dir(tmp_path)
    outcomes = [outcome for outcome in default_outcomes(offline=False) if outcome.tool != "semgrep"]
    install_fake_scan(monkeypatch, outcomes=outcomes)
    output_dir = tmp_path / "out"

    rc = main(["scan", str(project), "--no-ai", "--json", "--output", str(output_dir)])

    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    payload = json.loads((output_dir / "findings.json").read_text(encoding="utf-8"))
    checks = payload["checks"]
    assert [check["tool"] for check in checks] == EXPECTED_TOOL_ORDER
    assert len(checks) == 16
    semgrep = next(check for check in checks if check["tool"] == "semgrep")
    assert semgrep["kind"] == "scanner"
    assert semgrep["status"] == "failed"
    assert semgrep["reason_code"] == "runner_error"
    assert semgrep["reason"]
    assert payload["summary"]["complete"] is False
    assert payload["summary"]["checks"]["failed"] == 1
    assert payload["summary"]["checks"]["not_run"] >= 1
    lowered = captured.out.lower()
    assert "did not run" in lowered
    assert "all clean" not in lowered
    assert "does not cover everything" in lowered


def test_scan_warnings_are_sanitized_deduplicated_and_ordered(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    secret = "vibecheck-demo-password-123"
    project = make_project_dir(tmp_path)
    outcomes = [
        RunnerOutcome(
            tool="ruff",
            status=CheckStatus.RAN,
            raw_findings=[
                RawFinding(
                    tool="ruff",
                    rule="ruff/NOT_IN_CATALOG",
                    file="main.py",
                    line=2,
                    metadata={"password": secret},
                )
            ],
        ),
        *default_outcomes(offline=True)[1:],
    ]
    install_fake_scan(
        monkeypatch,
        outcomes=outcomes,
        project_warnings=(
            f"Project warning \x1b[31mwith {secret}\x1b[0m",
            "Duplicate warning",
            "Duplicate warning",
        ),
    )
    output_dir = tmp_path / "out"

    rc = main(["scan", str(project), "--json", "--offline", "--output", str(output_dir)])

    captured = capsys.readouterr()
    assert rc == 0
    assert "\x1b" not in captured.out
    assert secret not in captured.out
    json_text = (output_dir / "findings.json").read_text(encoding="utf-8")
    assert secret not in json_text
    payload = json.loads(json_text)
    warnings = payload["warnings"]
    assert len(warnings) == 3
    assert warnings[0].startswith("Project warning")
    assert "Duplicate warning" in warnings
    assert warnings.count("Duplicate warning") == 1
    assert "ruff/NOT_IN_CATALOG" in warnings[2]
    assert "password" not in warnings[2]
    assert payload["findings"][0]["rule"] == "ruff/NOT_IN_CATALOG"
    assert payload["findings"][0]["severity"] == "fix_soon"
    assert payload["findings"][0]["confidence"] == "possible"
    assert "Warnings" in captured.out


def test_scan_sandbox_falls_back_outside_project_when_temp_is_inside_project(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    project = make_project_dir(tmp_path)
    sandboxes: list[Path] = []
    install_fake_scan(monkeypatch, sandbox_records=sandboxes)
    monkeypatch.setattr(scan_module.tempfile, "gettempdir", lambda: str(project))
    before = tree_snapshot(project)

    rc = main(["scan", str(project), "--no-ai"])

    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    assert len(sandboxes) == 1
    sandbox = sandboxes[0]
    assert sandbox.parent == project.resolve().parent
    assert not scan_module.paths.is_within(sandbox, project.resolve())
    assert not sandbox.exists()
    assert tree_snapshot(project) == before
    assert not any(p.name.startswith("vibecheck-sandbox-") for p in tmp_path.iterdir())


def test_scan_os_error_becomes_safe_operational_error_exit_one_and_cleans_sandbox(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    project = make_project_dir(tmp_path)
    sandboxes: list[Path] = []
    install_fake_scan(
        monkeypatch,
        run_exc=OSError("raw path /tmp/secret-output"),
        sandbox_records=sandboxes,
    )
    output_dir = tmp_path / "out"
    before = tree_snapshot(tmp_path)

    rc = main(["scan", str(project), "--output", str(output_dir)])

    captured = capsys.readouterr()
    assert rc == 1
    assert captured.out == ""
    assert "file or system error" in captured.err
    assert "raw path" not in captured.err
    assert "Traceback" not in captured.err
    assert len(sandboxes) == 1
    assert not sandboxes[0].exists()
    assert not output_dir.exists()
    assert tree_snapshot(tmp_path) == before


def test_scan_unexpected_exception_and_keyboard_interrupt_exit_codes_and_cleanup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    project = make_project_dir(tmp_path)
    sandboxes: list[Path] = []
    install_fake_scan(
        monkeypatch,
        run_exc=RuntimeError("SECRET RAW TOOL OUTPUT"),
        sandbox_records=sandboxes,
    )

    rc = main(["scan", str(project), "--output", str(tmp_path / "out1")])
    captured = capsys.readouterr()
    assert rc == 1
    assert captured.out == ""
    assert "unexpected error" in captured.err
    assert "RuntimeError" in captured.err
    assert "SECRET RAW TOOL OUTPUT" not in captured.err
    assert len(sandboxes) == 1 and not sandboxes[0].exists()

    interrupt_sandboxes: list[Path] = []
    install_fake_scan(
        monkeypatch,
        run_exc=KeyboardInterrupt(),
        sandbox_records=interrupt_sandboxes,
    )
    rc2 = main(["scan", str(project), "--output", str(tmp_path / "out2")])
    captured2 = capsys.readouterr()
    assert rc2 == 130
    assert captured2.out == ""
    assert "Interrupted." in captured2.err
    assert len(interrupt_sandboxes) == 1
    assert not interrupt_sandboxes[0].exists()
    assert not (tmp_path / "out2").exists()


def test_doctor_text_calls_run_doctor_and_writes_exact_output(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    marker = "DOCTOR-MARKER-TEXT\nsecond line\n"
    calls: list[bool] = []

    def fake_run_doctor(*, as_json: bool = False) -> str:
        calls.append(as_json)
        return marker

    monkeypatch.setattr(tools, "run_doctor", fake_run_doctor)

    rc = main(["doctor"])

    captured = capsys.readouterr()
    assert rc == 0
    assert calls == [False]
    assert captured.out == marker
    assert captured.err == ""


def test_doctor_json_calls_run_doctor_with_as_json_true(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    marker = '{"marker": true}\n'
    calls: list[bool] = []

    def fake_run_doctor(*, as_json: bool = False) -> str:
        calls.append(as_json)
        return marker

    monkeypatch.setattr(tools, "run_doctor", fake_run_doctor)

    rc = main(["doctor", "--json"])

    captured = capsys.readouterr()
    assert rc == 0
    assert calls == [True]
    assert captured.out == marker
    assert captured.err == ""


def test_subprocess_version_smoke(tmp_path: Path) -> None:
    result = run_module(tmp_path, "--version")
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "vibecheck 0.1.0"
    assert result.stderr == ""


def test_subprocess_doctor_json_smoke(tmp_path: Path) -> None:
    result = run_module(tmp_path, "doctor", "--json")
    assert result.returncode == 0, result.stderr
    assert result.stderr == ""
    payload = json.loads(result.stdout)
    assert payload["vibecheck_version"] == "0.1.0"
    assert len(payload["tools"]) == 10
    names = [row["name"] for row in payload["tools"]]
    assert names == [
        "Ruff",
        "Bandit",
        "pip-audit",
        "ESLint",
        "npm audit",
        "Semgrep",
        "Gitleaks",
        "Node.js",
        "npm",
        "Ollama",
    ]
