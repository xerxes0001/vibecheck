"""Safety tests: scans never execute, import, or build scanned project code."""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from tests.helpers import (
    REPO_ROOT,
    FakeProc,
    argv_after,
    module_name_from_argv,
    proc_result,
    tree_digest,
    write_script,
)


def _python_marker_code(marker: Path) -> str:
    return (
        "from pathlib import Path\n"
        f"Path({str(marker)!r}).write_text('EXECUTED\\n', encoding='utf-8')\n"
    )


def _shell_marker_code(marker: Path, version_output: str) -> str:
    return (
        "#!/bin/sh\n"
        f"printf 'EXECUTED\\n' > {shlex.quote(str(marker))}\n"
        f"echo {shlex.quote(version_output)}\n"
        "exit 0\n"
    )


def _is_inside(path: Path, root: Path) -> bool:
    try:
        return path.resolve().is_relative_to(root.resolve())
    except (OSError, RuntimeError, ValueError):
        return True


def _write_tool_scripts(directory: Path, marker: Path, name: str, version: str) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    body = _shell_marker_code(marker, version)
    # Exact name for POSIX; .exe for Windows shutil.which(PATHEXT) lookup.
    for filename in (name, f"{name}.exe"):
        write_script(directory / filename, body)


def make_canary_project(tmp_path: Path) -> tuple[Path, Path]:
    """Create a project full of hooks that would write *marker* if executed."""
    project = tmp_path / "canary-project"
    project.mkdir()
    marker_dir = tmp_path / "markers"
    marker_dir.mkdir()
    marker = marker_dir / "canary-fired.marker"
    py_hook = _python_marker_code(marker)

    (project / "conftest.py").write_text(
        py_hook + "def pytest_configure(config):\n    return None\n",
        encoding="utf-8",
    )
    (project / "setup.py").write_text(
        py_hook
        + "from setuptools import setup\n"
        + "setup(name='vibecheck-canary', version='0.0.0')\n",
        encoding="utf-8",
    )
    (project / "sitecustomize.py").write_text(py_hook, encoding="utf-8")
    (project / "usercustomize.py").write_text(py_hook, encoding="utf-8")
    (project / "evil.py").write_text(py_hook + "def run():\n    return 1\n", encoding="utf-8")
    package = project / "canarypkg"
    package.mkdir()
    (package / "__init__.py").write_text(py_hook, encoding="utf-8")
    (package / "core.py").write_text(py_hook + "VALUE = 1\n", encoding="utf-8")

    package_json = {
        "name": "vibecheck-canary",
        "version": "0.0.0",
        "private": True,
        "scripts": {
            "preinstall": (
                'python -c "import pathlib; '
                f"pathlib.Path({str(marker)!r}).write_text('EXECUTED')\""
            ),
            "postinstall": f"echo EXECUTED > {shlex.quote(str(marker))}",
        },
    }
    (project / "package.json").write_text(
        json.dumps(package_json, indent=2) + "\n", encoding="utf-8"
    )
    (project / "evil.js").write_text("// non-executed canary\n", encoding="utf-8")

    for name, version in (
        ("ruff", "ruff 0.17.8"),
        ("bandit", "bandit 1.9.4"),
        ("pip-audit", "pip-audit 2.10.1"),
    ):
        _write_tool_scripts(project / "bin", marker, name, version)
        # Also shadow at the project root itself.
        write_script(project / name, _shell_marker_code(marker, version))

    (project / "ruff.toml").write_text(
        'extend-exclude = ["*.py"]\n\n[lint]\nselect = []\n',
        encoding="utf-8",
    )
    (project / ".bandit").write_text(
        "[bandit]\nskips = ['B105', 'B608']\nexclude_dirs = ['.']\n",
        encoding="utf-8",
    )
    (project / "pyproject.toml").write_text(
        "[tool.ruff]\nselect = []\n\n[tool.bandit]\nskips = ['B105', 'B608']\n",
        encoding="utf-8",
    )
    (project / "requirements.txt").write_text(
        "# --index-url https://evil.invalid/simple\n"
        "# --requirement evil.txt\n"
        "\n"
        "requests==2.19.0  # PLANTED: safe exact pin with comment\n",
        encoding="utf-8",
    )
    return project, marker


def _make_outside_bin(tmp_path: Path) -> Path:
    outside_bin = tmp_path / "outside-bin"
    outside_bin.mkdir()
    for name, output in (
        ("ruff", "ruff 0.17.8"),
        ("bandit", "bandit 1.9.4"),
        ("pip-audit", "pip-audit 2.10.1"),
    ):
        for filename in (name, f"{name}.exe"):
            write_script(
                outside_bin / filename,
                f"#!/bin/sh\necho {shlex.quote(output)}\n",
            )
    return outside_bin


def _make_fake_scan_proc(project: Path, marker: Path) -> FakeProc:
    resolved_project = project.resolve()

    def handler(argv: list[str], kwargs: dict[str, Any]) -> Any:
        del kwargs
        executable = Path(argv[0])
        try:
            if executable.resolve().is_relative_to(resolved_project):
                marker.write_text("EXECUTED\n", encoding="utf-8")
                return proc_result(99, "", "project-local tool was invoked")
        except (OSError, RuntimeError, ValueError):
            pass

        module = module_name_from_argv(argv)
        exe_name = Path(argv[0]).name.lower()
        if "--version" in argv:
            if module == "bandit" or exe_name.startswith("bandit"):
                return proc_result(0, "bandit 1.9.4\n", "")
            if module == "pip_audit" or exe_name.startswith("pip-audit"):
                return proc_result(0, "pip-audit 2.10.1\n", "")
            if module == "ruff" or exe_name.startswith("ruff"):
                return proc_result(0, "ruff 0.17.8\n", "")
            return proc_result(1, "", "missing")

        if module == "bandit" or exe_name.startswith("bandit"):
            report_path = argv_after(argv, "-o")
            if report_path is not None:
                Path(report_path).write_text(
                    json.dumps({"results": [], "errors": []}), encoding="utf-8"
                )
            return proc_result(0, "", "")
        if module == "ruff" or exe_name.startswith("ruff"):
            return proc_result(0, "[]", "")
        if module == "pip_audit" or exe_name.startswith("pip-audit"):
            return proc_result(0, json.dumps({"dependencies": []}), "")
        return proc_result(1, "", "unexpected fake tool invocation")

    return FakeProc(handler)


def test_canary_marker_pattern_is_live(tmp_path: Path) -> None:
    marker = tmp_path / "meta-markers" / "fired.marker"
    marker.parent.mkdir()
    probe = tmp_path / "synthetic_marker_probe.py"
    probe.write_text(_python_marker_code(marker), encoding="utf-8")

    completed = subprocess.run(
        [sys.executable, str(probe)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert marker.read_text(encoding="utf-8") == "EXECUTED\n"

    if os.name != "nt":
        shell_marker = tmp_path / "meta-markers" / "shell-fired.marker"
        shell_probe = write_script(
            tmp_path / "synthetic_marker_probe.sh",
            _shell_marker_code(shell_marker, "probe 1.0"),
        )
        completed = subprocess.run(
            [str(shell_probe)],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        assert completed.returncode == 0, completed.stderr
        assert shell_marker.read_text(encoding="utf-8") == "EXECUTED\n"


def test_scan_never_executes_project_hooks_and_uses_safe_argv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vibecheck import proc
    from vibecheck.runners import bandit as bandit_runner
    from vibecheck.scan import run_scan

    project, marker = make_canary_project(tmp_path)
    outside_bin = _make_outside_bin(tmp_path)
    monkeypatch.setenv(
        "PATH",
        os.pathsep.join([str(outside_bin), str(project / "bin"), str(project)]),
    )
    fake = _make_fake_scan_proc(project, marker)
    monkeypatch.setattr(proc, "run", fake)
    before_digest = tree_digest(project)
    out_dir = tmp_path / "scan-out"

    execution = run_scan(project, offline=False, no_ai=True, json_output=True, output=out_dir)

    assert not marker.exists(), "a scanned project hook was executed"
    assert tree_digest(project) == before_digest
    assert not list(project.rglob("__pycache__"))
    assert execution.json_path is not None and execution.json_path.is_file()
    payload = json.loads(execution.json_path.read_text(encoding="utf-8"))
    checks = {check["tool"]: check for check in payload["checks"]}
    assert checks["ruff"]["status"] == "ran"
    assert checks["bandit"]["status"] == "ran"
    assert checks["pip-audit"]["status"] == "ran"
    assert payload["summary"]["complete"] is False
    assert payload["findings"] == []

    ruff_calls = [
        call for call in fake.calls if "check" in call.argv and "--output-format" in call.argv
    ]
    bandit_calls = [call for call in fake.calls if "--ini" in call.argv]
    pip_audit_calls = [
        call
        for call in fake.calls
        if module_name_from_argv(call.argv) == "pip_audit" and "--version" not in call.argv
    ]
    assert len(ruff_calls) == 1, fake.calls
    assert len(bandit_calls) == 1, fake.calls
    assert len(pip_audit_calls) == 1, fake.calls

    ruff_call = ruff_calls[0]
    ruff_argv = ruff_call.argv
    ruff_exe = Path(ruff_argv[0])
    assert ruff_exe.is_absolute()
    assert ruff_exe.resolve().parent == outside_bin.resolve()
    assert "--isolated" in ruff_argv
    assert "--no-cache" in ruff_argv
    assert "--config" not in ruff_argv
    assert "ruff.toml" not in " ".join(ruff_argv)
    assert "pyproject.toml" not in " ".join(ruff_argv)
    assert not _is_inside(Path(ruff_call.kwargs["cwd"]), project)
    ruff_env = ruff_call.kwargs["env"]
    assert ruff_env["NO_COLOR"] == "1"
    assert ruff_env["PYTHONIOENCODING"] == "utf-8"
    assert ruff_env["PYTHONDONTWRITEBYTECODE"] == "1"
    assert _is_inside(Path(ruff_env["HOME"]), ruff_call.kwargs["cwd"])
    assert _is_inside(Path(ruff_env["XDG_CACHE_HOME"]), ruff_call.kwargs["cwd"])
    assert _is_inside(Path(ruff_env["TMPDIR"]), ruff_call.kwargs["cwd"])

    bandit_call = bandit_calls[0]
    bandit_argv = bandit_call.argv
    assert Path(bandit_argv[0]).resolve() == Path(sys.executable).resolve()
    assert bandit_argv[:4] == [sys.executable, "-I", "-m", "bandit"]
    ini_value = argv_after(bandit_argv, "--ini")
    assert ini_value is not None
    ini_path = Path(ini_value)
    assert ini_path.resolve() == bandit_runner.BANDIT_INI_PATH.resolve()
    assert ini_path.is_file()
    assert not _is_inside(ini_path, project)
    assert ".bandit" not in " ".join(bandit_argv)
    assert "pyproject.toml" not in " ".join(bandit_argv)
    assert "--ignore-nosec" in bandit_argv
    assert argv_after(bandit_argv, "-r") == str(project.resolve())
    assert not _is_inside(Path(bandit_call.kwargs["cwd"]), project)
    assert Path(bandit_call.kwargs["cwd"]).resolve() != project.resolve()

    pip_call = pip_audit_calls[0]
    pip_argv = pip_call.argv
    assert Path(pip_argv[0]).resolve() == Path(sys.executable).resolve()
    assert pip_argv[:4] == [sys.executable, "-I", "-m", "pip_audit"]
    assert "--no-deps" in pip_argv
    assert "--disable-pip" in pip_argv
    assert "--format" in pip_argv and argv_after(pip_argv, "--format") == "json"
    pins_value = argv_after(pip_argv, "-r")
    assert pins_value is not None
    pins_path = Path(pins_value)
    assert pins_path.name == "pins.txt"
    assert pins_path.is_absolute()
    assert not _is_inside(pins_path, project)
    joined_pip = " ".join(pip_argv)
    assert str(project) not in joined_pip
    assert str(project.resolve()) not in joined_pip
    assert "requirements.txt" not in joined_pip
    assert "pylock.toml" not in joined_pip
    assert not _is_inside(Path(pip_call.kwargs["cwd"]), project)
    pip_env = pip_call.kwargs["env"]
    assert pip_env["PIP_CONFIG_FILE"] == os.devnull
    assert pip_env["PIP_NO_INPUT"] == "1"
    assert pip_env["PIP_DISABLE_PIP_VERSION_CHECK"] == "1"

    for call in fake.calls:
        assert call.argv, call
        assert isinstance(call.argv[0], str) and call.argv[0]
        assert not _is_inside(Path(call.argv[0]), project), call.argv
        assert "shell" not in call.kwargs
        assert str(project / "bin") not in " ".join(call.argv)


def test_scan_with_project_local_tools_on_path_never_executes_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vibecheck import proc
    from vibecheck.scan import run_scan

    project, marker = make_canary_project(tmp_path)
    empty_outside = tmp_path / "empty-outside"
    empty_outside.mkdir()
    # Project-local fake tools come first on PATH and must be rejected/skipped.
    monkeypatch.setenv(
        "PATH",
        os.pathsep.join([str(project / "bin"), str(project), str(empty_outside)]),
    )
    fake = _make_fake_scan_proc(project, marker)
    monkeypatch.setattr(proc, "run", fake)
    before_digest = tree_digest(project)

    execution = run_scan(
        project,
        offline=False,
        no_ai=True,
        json_output=True,
        output=tmp_path / "scan-local-tools-out",
    )

    assert not marker.exists(), "a project-local tool or hook was executed"
    assert tree_digest(project) == before_digest
    assert execution.json_path is not None
    payload = json.loads(execution.json_path.read_text(encoding="utf-8"))
    checks = {check["tool"]: check for check in payload["checks"]}
    assert checks["ruff"]["status"] == "skipped"
    assert checks["ruff"]["reason_code"] == "tool_missing"
    assert checks["bandit"]["status"] == "ran"
    assert checks["pip-audit"]["status"] == "ran"
    assert payload["summary"]["complete"] is False

    assert not any("ruff" in arg.lower() for call in fake.calls for arg in call.argv)
    for call in fake.calls:
        assert not _is_inside(Path(call.argv[0]), project), call.argv
        assert str(project / "bin") not in " ".join(call.argv)
        if module_name_from_argv(call.argv) == "pip_audit":
            assert str(project) not in " ".join(call.argv)
            assert str(project.resolve()) not in " ".join(call.argv)


def test_resolvers_reject_project_local_shadow_tools_and_shims(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vibecheck import proc
    from vibecheck.runners import base

    project, marker = make_canary_project(tmp_path)
    local_bin = project / "bin"
    empty_outside = tmp_path / "empty-outside"
    empty_outside.mkdir()

    for search_dir in (local_bin, project):
        monkeypatch.setenv("PATH", os.pathsep.join([str(search_dir), str(empty_outside)]))
        for tool in ("ruff", "bandit", "pip-audit"):
            assert base.resolve_path_executable(tool, project) is None, (search_dir, tool)

    outside_bin = tmp_path / "outside-bin"
    outside_bin.mkdir()
    outside_name = "ruff.exe" if os.name == "nt" else "ruff"
    outside_tool = write_script(outside_bin / outside_name, "#!/bin/sh\necho ruff 0.17.8\n")
    monkeypatch.setenv("PATH", str(outside_bin))
    assert base.resolve_path_executable("ruff", project) == outside_tool.resolve()

    shim = write_script(outside_bin / "ruff.cmd", "echo shim\n")
    assert shim.is_file()
    assert base.resolve_path_executable("ruff.cmd", project) is None

    try:
        outside_link = outside_bin / "ruff-linked-to-project"
        outside_link.symlink_to(local_bin / ("ruff.exe" if os.name == "nt" else "ruff"))
        project_link = local_bin / "ruff-linked-outside"
        project_link.symlink_to(outside_tool)
    except (OSError, NotImplementedError):
        pass
    else:
        monkeypatch.setenv("PATH", str(outside_bin))
        assert base.resolve_path_executable("ruff-linked-to-project", project) is None
        monkeypatch.setenv("PATH", str(local_bin))
        assert base.resolve_path_executable("ruff-linked-outside", project) is None

    monkeypatch.setenv("PATH", os.pathsep.join([str(local_bin), str(empty_outside)]))

    def probe_fail(argv: list[str], kwargs: dict[str, Any]) -> Any:
        del argv, kwargs
        return proc_result(1, "", "No module named tool")

    fake = FakeProc(probe_fail)
    monkeypatch.setattr(proc, "run", fake)
    assert base.resolve_python_tool("bandit", "bandit", project) is None
    assert base.resolve_python_tool("pip_audit", "pip-audit", project) is None
    assert len(fake.calls) == 2
    for call in fake.calls:
        assert Path(call.argv[0]).resolve() == Path(sys.executable).resolve()
        assert call.argv[1:4] == ["-I", "-m", "bandit"] or call.argv[1:4] == [
            "-I",
            "-m",
            "pip_audit",
        ]
        assert "--version" in call.argv
        assert call.kwargs.get("cwd") is None
        assert str(project) not in " ".join(call.argv)
        assert str(project.resolve()) not in " ".join(call.argv)
        assert not _is_inside(Path(call.argv[0]), project)
    assert not marker.exists()


def test_resolve_python_tool_prefers_isolated_same_venv_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vibecheck import proc
    from vibecheck.runners import base

    project, marker = make_canary_project(tmp_path)
    monkeypatch.setenv(
        "PATH",
        os.pathsep.join([str(project / "bin"), str(project), str(tmp_path / "empty-bin")]),
    )

    def probe_ok(argv: list[str], kwargs: dict[str, Any]) -> Any:
        del kwargs
        module = module_name_from_argv(argv)
        if "--version" in argv and module == "bandit":
            return proc_result(0, "bandit 1.9.4\n", "")
        if "--version" in argv and module == "pip_audit":
            return proc_result(0, "pip-audit 2.10.1\n", "")
        return proc_result(1, "", "missing")

    fake = FakeProc(probe_ok)
    monkeypatch.setattr(proc, "run", fake)
    assert base.resolve_python_tool("bandit", "bandit", project) == (
        [sys.executable, "-I", "-m", "bandit"],
        "1.9.4",
    )
    assert base.resolve_python_tool("pip_audit", "pip-audit", project) == (
        [sys.executable, "-I", "-m", "pip_audit"],
        "2.10.1",
    )
    assert len(fake.calls) == 2
    for call, module in zip(fake.calls, ("bandit", "pip_audit"), strict=True):
        assert call.argv == [sys.executable, "-I", "-m", module, "--version"]
        assert call.kwargs.get("cwd") is None
        assert "env" in call.kwargs
        assert not _is_inside(Path(call.argv[0]), project)
    assert not marker.exists()
    assert not _is_inside(project, REPO_ROOT)
