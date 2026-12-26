"""Tests for project detection and shared runner helpers (CORE-safe)."""

from __future__ import annotations

import os
import sys
from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import Any

import pytest

from vibecheck import detect as detect_mod
from vibecheck import proc
from vibecheck.detect import detect_project
from vibecheck.models import CheckStatus
from vibecheck.runners import base
from vibecheck.runners.base import RawFinding, RunnerOutcome


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _make_executable(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    path.chmod(0o755)
    return path


# ---------------------------------------------------------------------------
# Detection


def test_detect_python_project_sorted_and_ignored_dirs(tmp_path: Path) -> None:
    _write(tmp_path / "app.py", "a = 1\n")
    _write(tmp_path / "zeta.py", "x = 1\n")
    _write(tmp_path / "pkg" / "b.py", "y = 2\n")
    _write(tmp_path / "pkg" / "a.py", "z = 3\n")
    _write(tmp_path / "app.pyi", "def f() -> None: ...\n")
    for ignored in (".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"):
        _write(tmp_path / ignored / "hidden.py", "hidden = 1\n")
    _write(tmp_path / "requirements.txt", "requests==2.19.0\n")
    _write(tmp_path / ".env", "APP_NAME=demo\n")
    _write(tmp_path / "pyproject.toml", "[project]\nname = 'demo'\n")

    info = detect_project(tmp_path)

    assert info.root == tmp_path.resolve()
    assert info.python_files == ("app.py", "pkg/a.py", "pkg/b.py", "zeta.py")
    assert info.javascript_files == ()
    assert info.languages == ("python",)
    assert info.has_python is True
    assert info.has_javascript is False
    assert info.root_files == (
        ".env",
        "app.py",
        "app.pyi",
        "pyproject.toml",
        "requirements.txt",
        "zeta.py",
    )
    assert info.warnings == ()


def test_detect_javascript_files_and_package_json(tmp_path: Path) -> None:
    for name in ("a.js", "b.jsx", "c.mjs", "d.cjs", "e.ts", "f.tsx"):
        _write(tmp_path / "web" / name, "// js\n")
    _write(tmp_path / "web" / "ignored.pyi", "x = 1\n")
    _write(tmp_path / "package.json", "{}\n")

    info = detect_project(tmp_path)

    assert info.javascript_files == (
        "web/a.js",
        "web/b.jsx",
        "web/c.mjs",
        "web/d.cjs",
        "web/e.ts",
        "web/f.tsx",
    )
    assert info.python_files == ()
    assert info.languages == ("javascript",)
    assert info.has_javascript is True
    assert info.has_python is False
    assert info.root_files == ("package.json",)


def test_detect_both_languages_ordering(tmp_path: Path) -> None:
    _write(tmp_path / "app.py", "x = 1\n")
    _write(tmp_path / "web" / "index.ts", "export {};\n")
    _write(tmp_path / "package.json", "{}\n")
    _write(tmp_path / "pylock.toml", 'lock-version = "1.0"\n')

    info = detect_project(tmp_path)

    assert info.languages == ("python", "javascript")
    assert info.has_python and info.has_javascript
    assert info.root_files == ("app.py", "package.json", "pylock.toml")


@pytest.mark.parametrize(
    "manifest",
    ["requirements.txt", "requirements-dev.txt", "pyproject.toml", "pylock.toml"],
)
def test_detect_python_manifest_without_py_files(tmp_path: Path, manifest: str) -> None:
    _write(tmp_path / manifest, "x\n")

    info = detect_project(tmp_path)

    assert info.python_files == ()
    assert info.has_python is True
    assert info.languages == ("python",)
    assert info.root_files == (manifest,)


def test_detect_package_json_alone_marks_javascript(tmp_path: Path) -> None:
    _write(tmp_path / "package.json", "{}\n")

    info = detect_project(tmp_path)

    assert info.has_javascript is True
    assert info.languages == ("javascript",)


def test_detect_cap_warns_and_stops(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("a.py", "b.py", "c.py"):
        _write(tmp_path / name, "x = 1\n")
    monkeypatch.setattr(detect_mod, "_MAX_FILES", 2)

    info = detect_project(tmp_path)

    assert len(info.python_files) <= 2
    assert any("more than 2 files" in warning for warning in info.warnings)


def test_detect_unreadable_dir_warns_without_crashing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(tmp_path / "ok.py", "x = 1\n")
    blocked = tmp_path / "locked"
    blocked.mkdir()
    _write(blocked / "secret.py", "y = 2\n")
    real_scandir = os.scandir

    def fake_scandir(path: Any) -> Any:
        if Path(path) == blocked:
            raise PermissionError("blocked")
        return real_scandir(path)

    monkeypatch.setattr(detect_mod.os, "scandir", fake_scandir)

    info = detect_project(tmp_path)

    assert info.python_files == ("ok.py",)
    assert len(info.warnings) == 1
    assert "locked" in info.warnings[0]
    assert str(tmp_path) not in info.warnings[0]


def test_detect_unreadable_root_warns(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_scandir(path: Any) -> Any:
        raise PermissionError("no access")

    monkeypatch.setattr(detect_mod.os, "scandir", fake_scandir)

    info = detect_project(tmp_path)

    assert info.python_files == ()
    assert info.javascript_files == ()
    assert info.root_files == ()
    assert info.languages == ()
    assert len(info.warnings) == 1


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlink semantics")
def test_detect_skips_symlinks_and_loops(tmp_path: Path) -> None:
    project = tmp_path / "project"
    outside = tmp_path / "outside"
    _write(project / "real.py", "x = 1\n")
    _write(outside / "escaped.py", "y = 2\n")
    (project / "link.py").symlink_to(outside / "escaped.py")
    (project / "linkdir").symlink_to(outside, target_is_directory=True)
    (project / "loop").symlink_to(project / "loop", target_is_directory=True)

    info = detect_project(project)

    assert info.python_files == ("real.py",)
    assert info.root_files == ("real.py",)


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlink semantics")
def test_detect_resolves_root_path(tmp_path: Path) -> None:
    real = tmp_path / "real"
    _write(real / "app.py", "x = 1\n")
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)

    info = detect_project(link)

    assert info.root == real.resolve()
    assert info.python_files == ("app.py",)


def test_project_info_is_frozen(tmp_path: Path) -> None:
    info = detect_project(tmp_path)
    with pytest.raises(FrozenInstanceError):
        info.has_python = True  # type: ignore[misc]


# ---------------------------------------------------------------------------
# RawFinding / RunnerOutcome validation


def test_raw_finding_valid_and_metadata_copied() -> None:
    metadata = {"tool_confidence": "HIGH"}
    finding = RawFinding(
        tool="bandit",
        rule="bandit/B105",
        file="pkg/app.py",
        line=2,
        end_line=4,
        snippet="x = 1",
        category="secret",
        metadata=metadata,
    )
    metadata["tool_confidence"] = "LOW"
    assert finding.metadata == {"tool_confidence": "HIGH"}
    assert finding.end_line == 4


@pytest.mark.parametrize(
    "bad_file",
    ["/abs.py", "../x.py", "./x.py", "a/../b.py", "a//b.py", "", "a\x00b.py"],
)
def test_raw_finding_rejects_unsafe_paths(bad_file: str) -> None:
    with pytest.raises(ValueError):
        RawFinding(tool="ruff", rule="ruff/F821", file=bad_file, line=1)


@pytest.mark.parametrize("bad_line", [0, -1])
def test_raw_finding_rejects_nonpositive_line(bad_line: int) -> None:
    with pytest.raises(ValueError):
        RawFinding(tool="ruff", rule="ruff/F821", file="app.py", line=bad_line)


@pytest.mark.parametrize("bad_line", [True, "1", 1.0, None])
def test_raw_finding_rejects_non_int_line(bad_line: Any) -> None:
    with pytest.raises(TypeError):
        RawFinding(tool="ruff", rule="ruff/F821", file="app.py", line=bad_line)


def test_raw_finding_rejects_bad_end_line_and_empty_fields() -> None:
    with pytest.raises(ValueError):
        RawFinding(tool="ruff", rule="ruff/F821", file="app.py", line=3, end_line=2)
    with pytest.raises(ValueError):
        RawFinding(tool="", rule="ruff/F821", file="app.py", line=1)
    with pytest.raises(ValueError):
        RawFinding(tool="ruff", rule="", file="app.py", line=1)


def test_runner_outcome_coerces_status_and_validates() -> None:
    outcome = RunnerOutcome(tool="ruff", status="ran")  # type: ignore[arg-type]
    assert outcome.status is CheckStatus.RAN
    with pytest.raises(TypeError):
        RunnerOutcome(tool="ruff", status="bogus")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        RunnerOutcome(tool="ruff", status=CheckStatus.RAN, raw_findings=["nope"])  # type: ignore[list-item]


# ---------------------------------------------------------------------------
# sandbox_env / read_snippet / path normalization


def test_sandbox_env_creates_dirs_and_scrubs_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sandbox = tmp_path / "sandbox"
    monkeypatch.setenv("PIP_INDEX_URL", "https://evil.example/simple")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "canary")
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))

    env = base.sandbox_env(sandbox)

    for name in ("home", "tmp", "cache", "config"):
        assert (sandbox / name).is_dir()
    assert env["HOME"] == str(sandbox / "home")
    assert env["USERPROFILE"] == str(sandbox / "home")
    assert env["TMP"] == env["TEMP"] == env["TMPDIR"] == str(sandbox / "tmp")
    assert env["XDG_CACHE_HOME"].startswith(str(sandbox))
    assert env["XDG_CONFIG_HOME"].startswith(str(sandbox))
    assert env["NO_COLOR"] == "1"
    assert env["PYTHONIOENCODING"] == "utf-8"
    assert env["PATH"] == str(tmp_path / "bin")
    assert "PIP_INDEX_URL" not in env
    assert "AWS_SECRET_ACCESS_KEY" not in env


def test_read_snippet_masks_secrets_and_bounds_length(tmp_path: Path) -> None:
    _write(
        tmp_path / "app.py",
        'DB_PASSWORD = "vibecheck-demo-password-123"\n'
        'KEY = "AKIAVIBETESTFAKE0001"\n'
        "\x1b[31m" + "a" * 400 + "\n",
    )

    secret_snippet = base.read_snippet(tmp_path, "app.py", 1)
    assert "vibecheck-demo-password-123" not in secret_snippet
    assert "[REDACTED]" in secret_snippet
    key_snippet = base.read_snippet(tmp_path, "app.py", 2)
    assert "AKIAVIBETESTFAKE0001" not in key_snippet
    long_snippet = base.read_snippet(tmp_path, "app.py", 3, max_len=60)
    assert len(long_snippet) <= 60
    assert "\x1b" not in long_snippet
    assert base.read_snippet(tmp_path, "app.py", 99) == ""
    assert base.read_snippet(tmp_path, "missing.py", 1) == ""


def test_read_snippet_rejects_oversized_file(tmp_path: Path) -> None:
    (tmp_path / "big.py").write_bytes(b"x" * 1_000_001)
    assert base.read_snippet(tmp_path, "big.py", 1) == ""


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlink semantics")
def test_read_snippet_rejects_symlink_escape_and_loop(tmp_path: Path) -> None:
    project = tmp_path / "project"
    outside = tmp_path / "outside"
    _write(project / "ok.py", "x = 1\n")
    _write(outside / "secret.py", "SECRET = 'x'\n")
    (project / "escape.py").symlink_to(outside / "secret.py")
    (project / "loop.py").symlink_to(project / "loop.py")

    assert base.read_snippet(project, "escape.py", 1) == ""
    assert base.read_snippet(project, "loop.py", 1) == ""
    assert base.read_snippet(project, "ok.py", 1) == "x = 1"


def test_normalize_project_rel_accepts_inside_and_rejects_outside(tmp_path: Path) -> None:
    project = tmp_path / "project"
    outside = tmp_path / "outside"
    _write(project / "pkg" / "app.py", "x = 1\n")
    _write(outside / "secret.py", "x = 1\n")

    assert base.normalize_project_rel(str(project / "pkg" / "app.py"), project) == "pkg/app.py"
    assert base.normalize_project_rel("pkg/app.py", project) == "pkg/app.py"
    assert base.normalize_project_rel(str(outside / "secret.py"), project) is None
    assert base.normalize_project_rel("../outside/secret.py", project) is None
    assert base.normalize_project_rel("", project) is None
    assert base.normalize_project_rel("app.py\x00", project) is None
    assert base.normalize_project_rel(str(project), project) is None


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlink semantics")
def test_normalize_project_rel_rejects_symlink_escape_and_loop(tmp_path: Path) -> None:
    project = tmp_path / "project"
    outside = tmp_path / "outside"
    _write(project / "ok.py", "x = 1\n")
    _write(outside / "secret.py", "x = 1\n")
    (project / "escape.py").symlink_to(outside / "secret.py")
    (project / "loop.py").symlink_to(project / "loop.py")

    assert base.normalize_project_rel("escape.py", project) is None
    assert base.normalize_project_rel("loop.py", project) is None


# ---------------------------------------------------------------------------
# Executable and Python-tool resolution


def _fake_result(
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


@pytest.mark.skipif(os.name == "nt", reason="POSIX executable permissions")
def test_resolve_path_executable_returns_resolved_absolute(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bin_dir = tmp_path / "bin"
    real = _make_executable(tmp_path / "real" / "ruff")
    (bin_dir).mkdir()
    (bin_dir / "ruff").symlink_to(real)
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.setenv("PATH", str(bin_dir))

    resolved = base.resolve_path_executable("ruff", project)

    assert resolved == real.resolve()
    assert resolved is not None and resolved.is_absolute()


@pytest.mark.skipif(os.name == "nt", reason="POSIX executable permissions")
def test_resolve_path_executable_rejects_project_local_and_shims(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "project"
    project_bin = project / "bin"
    _make_executable(project_bin / "ruff")
    monkeypatch.setenv("PATH", str(project_bin))
    assert base.resolve_path_executable("ruff", project) is None

    shim_dir = tmp_path / "shims"
    _make_executable(shim_dir / "ruff.cmd")
    (shim_dir / "ruff").symlink_to(shim_dir / "ruff.cmd")
    monkeypatch.setenv("PATH", str(shim_dir))
    assert base.resolve_path_executable("ruff", project) is None
    assert base.resolve_path_executable("ruff.cmd", project) is None


def test_resolve_path_executable_missing_and_empty_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))
    assert base.resolve_path_executable("ruff", project) is None
    assert base.resolve_path_executable("", project) is None


def test_resolve_python_tool_prefers_same_venv_isolated_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    calls: list[tuple[list[str], dict[str, Any]]] = []
    monkeypatch.setenv("PYTHONPATH", "/evil/project")
    monkeypatch.setenv("PIP_INDEX_URL", "https://evil.example/simple")

    def fake_run(argv: list[str], **kwargs: Any) -> proc.ProcResult:
        calls.append((list(argv), kwargs))
        return _fake_result(0, "bandit 1.9.4\n  python version = 3.12.3\n")

    monkeypatch.setattr(proc, "run", fake_run)

    resolved = base.resolve_python_tool("bandit", "bandit", project)

    assert resolved == ([sys.executable, "-I", "-m", "bandit"], "1.9.4")
    assert len(calls) == 1
    argv, kwargs = calls[0]
    assert argv == [sys.executable, "-I", "-m", "bandit", "--version"]
    assert "cwd" not in kwargs or kwargs["cwd"] is None
    assert kwargs["timeout"] == 3.0
    env = kwargs["env"]
    assert "PYTHONPATH" not in env
    assert "PIP_INDEX_URL" not in env


@pytest.mark.skipif(os.name == "nt", reason="POSIX executable permissions")
def test_resolve_python_tool_console_fallback_uses_path_and_probes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    bin_dir = tmp_path / "bin"
    exe = _make_executable(bin_dir / "bandit")
    monkeypatch.setenv("PATH", str(bin_dir))
    calls: list[list[str]] = []

    def fake_run(argv: list[str], **kwargs: Any) -> proc.ProcResult:
        calls.append(list(argv))
        if argv[:2] == [sys.executable, "-I"]:
            return _fake_result(1, "", "No module named bandit")
        if argv == [str(exe.resolve()), "--version"]:
            return _fake_result(0, "", "bandit 1.9.4\n")
        return _fake_result(127)

    monkeypatch.setattr(proc, "run", fake_run)

    resolved = base.resolve_python_tool("bandit", "bandit", project)

    assert resolved == ([str(exe.resolve())], "1.9.4")
    assert calls[1] == [str(exe.resolve()), "--version"]


def test_resolve_python_tool_rejects_project_local_console_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    # The interpreter itself is inside the scanned project: never use it.
    fake_python = project / "bin" / "python"
    _write(fake_python, "#!/bin/sh\n")
    monkeypatch.setattr(base.sys, "executable", str(fake_python))
    calls: list[str] = []

    def fake_run(argv: list[str], **kwargs: Any) -> proc.ProcResult:
        calls.append(argv[0])
        return _fake_result(1)

    monkeypatch.setattr(proc, "run", fake_run)
    monkeypatch.setenv("PATH", str(project / "bin"))
    # No trusted console tool is available outside the project.
    assert base.resolve_python_tool("bandit", "bandit", project) is None
    assert str(fake_python) not in calls


def test_resolve_python_tool_missing_returns_none(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.setattr(proc, "run", lambda argv, **kwargs: _fake_result(1))
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    (tmp_path / "empty").mkdir()
    assert base.resolve_python_tool("pip_audit", "pip-audit", project) is None


def test_parse_version_first_match() -> None:
    assert base.parse_version("bandit 1.9.4\npython 3.12.3") == "1.9.4"
    assert base.parse_version("version 2.10") == "2.10"
    assert base.parse_version("no digits") is None
