"""Safety tests: scans must never modify or follow links inside the scanned folder."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from tests.helpers import (
    FakeProc,
    argv_after,
    module_name_from_argv,
    proc_result,
    tree_digest,
)


def make_project(tmp_path: Path, name: str = "myproj") -> Path:
    base = tmp_path / "work"
    project = base / name
    (project / "docs").mkdir(parents=True)
    (project / "app.py").write_text(
        "def greet(name):\n    return 'hello ' + name\n", encoding="utf-8"
    )
    (project / "docs" / "guide.md").write_text("# Guide\n", encoding="utf-8")
    (project / "requirements.txt").write_text("requests==2.19.0\n", encoding="utf-8")
    (project / ".env.example").write_text("APP_PORT=8000\n", encoding="utf-8")
    (project / ".gitignore").write_text("*\n!app.py\n", encoding="utf-8")
    (project / ".hidden-note").write_text("hidden but hashed\n", encoding="utf-8")
    return project


def make_fake_proc(project: Path) -> FakeProc:
    def handler(argv: list[str], kwargs: dict[str, object]) -> object:
        del kwargs
        module = module_name_from_argv(argv)
        executable = Path(argv[0]).name.lower() if argv else ""
        if "--version" in argv:
            if module == "bandit" or executable.startswith("bandit"):
                return proc_result(0, "bandit 1.9.4\n", "")
            if module == "pip_audit" or executable.startswith("pip-audit"):
                return proc_result(0, "pip-audit 2.10.1\n", "")
            if module == "ruff" or executable.startswith("ruff"):
                return proc_result(0, "ruff 0.17.8\n", "")
            return proc_result(1, "", "missing")
        if module == "bandit" or executable.startswith("bandit"):
            report = argv_after(argv, "-o")
            if report is not None:
                Path(report).write_text(json.dumps({"results": [], "errors": []}), encoding="utf-8")
            return proc_result(0, "", "")
        if module == "ruff" or executable.startswith("ruff"):
            return proc_result(0, "[]", "")
        if module == "pip_audit" or executable.startswith("pip-audit"):
            return proc_result(0, json.dumps({"dependencies": []}), "")
        return proc_result(1, "", "unexpected fake tool invocation")

    return FakeProc(handler)


def _prepare_isolated_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    empty_bin = tmp_path / "empty-bin"
    empty_bin.mkdir(exist_ok=True)
    monkeypatch.setenv("PATH", str(empty_bin))
    return empty_bin


def _assert_no_cache_artifacts(project: Path) -> None:
    forbidden = {
        "__pycache__",
        ".ruff_cache",
        ".pytest_cache",
        ".mypy_cache",
        ".tox",
        ".venv",
        "venv",
        "findings.json",
        "report.html",
        "bandit.json",
    }
    found = {p.name for p in project.rglob("*") if p.name in forbidden}
    assert not found, f"scan created cache/output artifacts inside project: {sorted(found)}"


def test_run_scan_does_not_modify_project_tree_or_create_caches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vibecheck import proc
    from vibecheck.scan import run_scan

    _prepare_isolated_env(monkeypatch, tmp_path)
    project = make_project(tmp_path)
    fake = make_fake_proc(project)
    monkeypatch.setattr(proc, "run", fake)

    before_digest = tree_digest(project)
    out_dir = tmp_path / "out-report"

    execution = run_scan(
        project,
        offline=True,
        no_ai=True,
        json_output=True,
        output=out_dir,
    )

    assert tree_digest(project) == before_digest
    _assert_no_cache_artifacts(project)
    assert execution.output_dir is not None
    assert execution.output_dir.resolve() == out_dir.resolve()
    assert execution.output_dir.resolve() != project.resolve()
    assert not str(execution.output_dir.resolve()).startswith(str(project.resolve()) + os.sep)
    assert execution.json_path is not None and execution.json_path.is_file()
    assert execution.result.scanned_folder == project.name
    payload = json.loads(execution.json_path.read_text(encoding="utf-8"))
    assert payload["scanned_folder"] == "myproj"
    assert payload["findings"] == []
    checks = {check["tool"]: check for check in payload["checks"]}
    assert checks["bandit"]["status"] == "ran"
    assert checks["ruff"]["status"] == "skipped"
    assert checks["ruff"]["reason_code"] == "tool_missing"
    assert checks["pip-audit"]["status"] == "skipped"
    assert checks["pip-audit"]["reason_code"] == "offline"
    assert (project / ".hidden-note").read_text(encoding="utf-8") == "hidden but hashed\n"
    assert all(not Path(call.argv[0]).is_relative_to(project) for call in fake.calls)


def test_default_output_is_created_as_sibling_outside_project(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from vibecheck import proc
    from vibecheck.cli import main

    _prepare_isolated_env(monkeypatch, tmp_path)
    project = make_project(tmp_path)
    fake = make_fake_proc(project)
    monkeypatch.setattr(proc, "run", fake)
    before_digest = tree_digest(project)

    rc = main(["scan", str(project), "--no-ai", "--offline", "--json"])
    captured = capsys.readouterr()

    assert rc == 0, captured.err
    assert tree_digest(project) == before_digest
    _assert_no_cache_artifacts(project)
    siblings = sorted((tmp_path / "work").glob(f"{project.name}-vibecheck-*"))
    assert len(siblings) == 1, siblings
    default_out = siblings[0]
    assert default_out.is_dir()
    assert default_out.resolve().parent == (tmp_path / "work").resolve()
    assert default_out.resolve() != project.resolve()
    assert not default_out.resolve().is_relative_to(project.resolve())
    assert (default_out / "findings.json").is_file()
    payload = json.loads((default_out / "findings.json").read_text(encoding="utf-8"))
    assert payload["scanned_folder"] == project.name
    assert captured.out, "terminal report should be printed to stdout"
    assert "Output folder:" in captured.out
    assert str(default_out) in captured.out


@pytest.mark.parametrize("relative_output", ["reports", "docs/reports", "."])
def test_output_inside_scanned_folder_is_rejected_exit_two(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    relative_output: str,
) -> None:
    from vibecheck import proc
    from vibecheck.cli import main

    _prepare_isolated_env(monkeypatch, tmp_path)
    project = make_project(tmp_path)
    fake = make_fake_proc(project)
    monkeypatch.setattr(proc, "run", fake)
    before_digest = tree_digest(project)
    target = project / relative_output if relative_output != "." else project

    rc = main(
        [
            "scan",
            str(project),
            "--no-ai",
            "--offline",
            "--json",
            "--output",
            str(target),
        ]
    )
    captured = capsys.readouterr()

    assert rc == 2
    assert "inside" in captured.err.lower() or "refus" in captured.err.lower()
    assert tree_digest(project) == before_digest
    assert not (project / "reports").exists()
    assert not (project / "docs" / "reports").exists()
    assert not (project / "findings.json").exists()
    assert not fake.calls, "output validation should reject before running tools"


def test_symlink_output_pointing_inside_project_is_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from vibecheck import proc
    from vibecheck.cli import main

    _prepare_isolated_env(monkeypatch, tmp_path)
    project = make_project(tmp_path)
    fake = make_fake_proc(project)
    monkeypatch.setattr(proc, "run", fake)
    link = tmp_path / "out-link"
    try:
        link.symlink_to(project / "reports", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available on this platform")
    before_digest = tree_digest(project)

    rc = main(
        [
            "scan",
            str(project),
            "--no-ai",
            "--offline",
            "--json",
            "--output",
            str(link),
        ]
    )
    captured = capsys.readouterr()

    assert rc == 2
    assert "inside" in captured.err.lower() or "refus" in captured.err.lower()
    assert tree_digest(project) == before_digest
    assert not (project / "reports").exists()
    assert not fake.calls


def test_scan_does_not_follow_project_symlinks_or_modify_outside(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vibecheck import proc
    from vibecheck.detect import detect_project
    from vibecheck.scan import run_scan

    _prepare_isolated_env(monkeypatch, tmp_path)
    project = make_project(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    outside_file = outside / "outside_only.py"
    outside_file.write_text("OUTSIDE_VALUE = 1\n", encoding="utf-8")
    try:
        (project / "linked_dir").symlink_to(outside, target_is_directory=True)
        (project / "linked.py").symlink_to(outside_file)
        (project / "loop").symlink_to(project, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available on this platform")

    fake = make_fake_proc(project)
    monkeypatch.setattr(proc, "run", fake)
    project_before = tree_digest(project)
    outside_before = tree_digest(outside)

    info = detect_project(project)
    assert "app.py" in info.python_files
    assert "linked.py" not in info.python_files
    assert all("outside" not in name and "linked" not in name for name in info.python_files)

    out_dir = tmp_path / "out-symlink"
    execution = run_scan(project, offline=True, no_ai=True, json_output=True, output=out_dir)
    assert tree_digest(project) == project_before
    assert tree_digest(outside) == outside_before
    payload = json.loads(execution.json_path.read_text(encoding="utf-8"))
    for finding in payload["findings"]:
        assert "linked" not in finding["file"]
        assert "outside" not in finding["file"]
    assert not any(
        "linked" in arg or "linked_dir" in arg or "outside_only" in arg
        for call in fake.calls
        for arg in call.argv
    )
