"""Tests for tool detection and the doctor report."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
import venv
from pathlib import Path
from typing import Any

import pytest

from vibecheck import __version__, proc, tools

EXPECTED_NAMES = [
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

EXPECTED_KINDS = {
    "Ruff": "scanner",
    "Bandit": "scanner",
    "pip-audit": "scanner",
    "ESLint": "scanner",
    "npm audit": "scanner",
    "Semgrep": "scanner",
    "Gitleaks": "scanner",
    "Node.js": "runtime",
    "npm": "runtime",
    "Ollama": "optional",
}

ROW_KEYS = {"name", "kind", "installed", "version", "path", "hint", "note"}


@pytest.fixture
def empty_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    empty_bin = tmp_path / "empty-bin"
    empty_bin.mkdir()
    monkeypatch.setenv("PATH", str(empty_bin))
    monkeypatch.delenv("VIBECHECK_ESLINT_HARNESS", raising=False)
    return empty_bin


def write_executable(path: Path, script: str) -> Path:
    path.write_text(script, encoding="utf-8", newline="\n")
    path.chmod(0o755)
    return path


def test_collect_tools_returns_ten_rows_in_order_with_valid_fields(empty_path: Path) -> None:
    rows = tools.collect_tools()

    assert [row.name for row in rows] == EXPECTED_NAMES
    assert {row.name: row.kind for row in rows} == EXPECTED_KINDS
    for row in rows:
        assert isinstance(row.name, str)
        assert row.kind in {"scanner", "runtime", "optional"}
        assert isinstance(row.installed, bool)
        assert row.version is None or isinstance(row.version, str)
        assert row.path is None or isinstance(row.path, str)
        assert isinstance(row.hint, str) and row.hint.strip()
        assert isinstance(row.note, str)
        if row.installed:
            assert row.path is not None
        else:
            assert row.version is None
            assert row.path is None

        data = row.to_dict()
        assert set(data) == ROW_KEYS
        assert data["name"] == row.name
        assert data["kind"] == row.kind
        assert data["installed"] is row.installed
        assert json.loads(json.dumps(data)) == data


def test_ollama_row_is_optional_and_missing_under_empty_path(empty_path: Path) -> None:
    rows = {row.name: row for row in tools.collect_tools()}
    ollama = rows["Ollama"]
    assert ollama.kind == "optional"
    assert ollama.installed is False
    assert "Optional" in ollama.hint


def test_eslint_missing_hint_has_npm_ci_command_and_harness_path(empty_path: Path) -> None:
    rows = {row.name: row for row in tools.collect_tools()}
    eslint = rows["ESLint"]
    harness = Path(tools.__file__).resolve().parent / "js_harness"
    assert eslint.installed is False
    assert "npm ci --prefix" in eslint.hint
    assert str(harness) in eslint.hint
    assert "--ignore-scripts" in eslint.hint


def test_eslint_hint_uses_vibecheck_eslint_harness_override(
    empty_path: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    override = tmp_path / "custom-harness"
    monkeypatch.setenv("VIBECHECK_ESLINT_HARNESS", str(override))

    rows = {row.name: row for row in tools.collect_tools()}
    eslint = rows["ESLint"]

    assert eslint.installed is False
    assert "npm ci --prefix" in eslint.hint
    assert str(override.resolve()) in eslint.hint
    assert "does not exist" in eslint.note


def test_run_doctor_json_structure_matches_contract(empty_path: Path) -> None:
    output = tools.run_doctor(as_json=True)
    payload = json.loads(output)

    assert set(payload) == {"vibecheck_version", "tools"}
    assert payload["vibecheck_version"] == __version__ == "0.1.0"
    assert [row["name"] for row in payload["tools"]] == EXPECTED_NAMES
    assert len(payload["tools"]) == 10
    for row in payload["tools"]:
        assert set(row) == ROW_KEYS
        assert row["kind"] in {"scanner", "runtime", "optional"}
        assert isinstance(row["installed"], bool)
        assert row["version"] is None or isinstance(row["version"], str)
        assert row["path"] is None or isinstance(row["path"], str)
        assert isinstance(row["hint"], str) and row["hint"].strip()
        assert isinstance(row["note"], str)


def test_run_doctor_text_lists_all_tools_hints_and_missing_status(empty_path: Path) -> None:
    rows = tools.collect_tools()
    text = tools.run_doctor(as_json=False)
    lines = text.splitlines()

    assert "VibeCheck 0.1.0 - doctor" in text
    assert "Tested versions:" in text
    for row in rows:
        assert row.name in text
        assert row.hint in text
        if not row.installed:
            assert any(line.strip().startswith(row.name) and "missing" in line for line in lines)
    assert sum(1 for line in lines if "hint:" in line) == 10


def test_doctor_empty_path_never_crashes_and_creates_no_files_in_cwd(
    empty_path: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workdir = tmp_path / "empty-cwd"
    workdir.mkdir()
    monkeypatch.chdir(workdir)

    text = tools.run_doctor(as_json=False)
    payload = json.loads(tools.run_doctor(as_json=True))

    assert "VibeCheck 0.1.0 - doctor" in text
    assert len(payload["tools"]) == 10
    assert [row["name"] for row in payload["tools"]] == EXPECTED_NAMES
    assert list(workdir.iterdir()) == []


def test_doctor_makes_no_network_socket_calls(
    empty_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail_socket(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("doctor must not open network sockets")

    monkeypatch.setattr(socket, "socket", fail_socket)
    monkeypatch.setattr(socket, "create_connection", fail_socket)

    payload = json.loads(tools.run_doctor(as_json=True))
    text = tools.run_doctor(as_json=False)

    assert len(payload["tools"]) == 10
    assert "VibeCheck 0.1.0 - doctor" in text


def test_versions_fixture_matches_doctor_pins() -> None:
    fixture = Path(__file__).parent / "fixtures" / "runners" / "VERSIONS.json"
    data = json.loads(fixture.read_text(encoding="utf-8"))

    assert data["verified_on"] == "2026-12-26"
    assert "PLAN.md" in data["source"]
    assert data["tools"]["ruff"] == tools.TESTED_RUFF == "0.17.8"
    assert data["tools"]["bandit"] == tools.TESTED_BANDIT == "1.9.4"
    assert data["tools"]["pip-audit"] == tools.TESTED_PIP_AUDIT == "2.10.1"
    assert data["tools"]["eslint"] == tools.TESTED_ESLINT == "10.17.0"
    assert data["tools"]["npm"] == tools.TESTED_NPM == "11.19.0"
    assert data["tools"]["semgrep"] == tools.TESTED_SEMGREP == "1.190.0"
    assert data["tools"]["gitleaks"] == tools.TESTED_GITLEAKS == "8.30.1"
    assert data["node"]["supported"] == tools.NODE_SUPPORTED_RANGE
    assert tools.NODE_SUPPORTED_RANGE == "^20.19 || ^22.13 || >=24"


@pytest.mark.posix
@pytest.mark.skipif(os.name != "posix", reason="fake executable scripts use POSIX shebangs")
def test_fake_ruff_and_gitleaks_versions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    write_executable(
        bin_dir / "ruff",
        f"#!{sys.executable}\nprint('ruff 0.17.8')\n",
    )
    write_executable(
        bin_dir / "gitleaks",
        f"#!{sys.executable}\n"
        "import sys\n"
        "if sys.argv[1:] == ['version']:\n"
        "    print('8.30.1')\n"
        "else:\n"
        "    sys.exit(2)\n",
    )
    monkeypatch.setenv("PATH", str(bin_dir))
    monkeypatch.delenv("VIBECHECK_ESLINT_HARNESS", raising=False)

    rows = {row.name: row for row in tools.collect_tools()}

    ruff = rows["Ruff"]
    assert ruff.installed is True
    assert ruff.kind == "scanner"
    assert ruff.version == "0.17.8"
    assert ruff.path is not None and Path(ruff.path).name == "ruff"
    assert "differs" not in ruff.note

    gitleaks = rows["Gitleaks"]
    assert gitleaks.installed is True
    assert gitleaks.kind == "scanner"
    assert gitleaks.version == "8.30.1"
    assert gitleaks.path is not None and Path(gitleaks.path).name == "gitleaks"
    assert "differs" not in gitleaks.note


@pytest.mark.posix
@pytest.mark.skipif(os.name != "posix", reason="fake executable scripts use POSIX shebangs")
def test_fake_node_npm_and_eslint_resolution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    node = write_executable(
        bin_dir / "node",
        f"#!{sys.executable}\n"
        "import sys\n"
        "args = sys.argv[1:]\n"
        "if args == ['--version']:\n"
        "    print('v24.21.0')\n"
        "elif any(arg.endswith('eslint.js') for arg in args):\n"
        "    print('v10.17.0')\n"
        "else:\n"
        "    print('11.19.0')\n",
    )
    npm_cli = tmp_path / "lib" / "node_modules" / "npm" / "bin" / "npm-cli.js"
    npm_cli.parent.mkdir(parents=True)
    npm_cli.write_text("// fake npm-cli.js for tests\n", encoding="utf-8")

    harness = tmp_path / "harness"
    eslint_js = harness / "node_modules" / "eslint" / "bin" / "eslint.js"
    eslint_js.parent.mkdir(parents=True)
    eslint_js.write_text("// fake eslint.js for tests\n", encoding="utf-8")
    (harness / "eslint.config.mjs").write_text("export default [];\n", encoding="utf-8")

    monkeypatch.setenv("PATH", str(bin_dir))
    monkeypatch.setenv("VIBECHECK_ESLINT_HARNESS", str(harness))

    rows = {row.name: row for row in tools.collect_tools()}

    node_row = rows["Node.js"]
    assert node_row.installed is True
    assert node_row.kind == "runtime"
    assert node_row.version == "24.21.0"
    assert node_row.path is not None
    assert Path(node_row.path).resolve() == node.resolve()
    assert "Supported" in node_row.note

    npm_row = rows["npm"]
    assert npm_row.installed is True
    assert npm_row.kind == "runtime"
    assert npm_row.version == "11.19.0"
    assert npm_row.path == str(npm_cli.resolve())
    assert "Tested with npm 11.19.0" in npm_row.note

    audit_row = rows["npm audit"]
    assert audit_row.installed is True
    assert audit_row.kind == "scanner"
    assert audit_row.version == "11.19.0"
    assert audit_row.path == str(npm_cli.resolve())

    eslint_row = rows["ESLint"]
    assert eslint_row.installed is True
    assert eslint_row.kind == "scanner"
    assert eslint_row.version == "10.17.0"
    assert eslint_row.path == str(eslint_js.resolve())
    assert "differs" not in eslint_row.note


@pytest.fixture
def fake_venv_python(tmp_path: Path) -> tuple[Path, Path]:
    venv_dir = tmp_path / "fake-venv"
    builder = venv.EnvBuilder(with_pip=False, symlinks=(os.name != "nt"))
    builder.create(str(venv_dir))
    python_exe = (
        venv_dir / "Scripts" / "python.exe" if os.name == "nt" else venv_dir / "bin" / "python"
    )
    result = subprocess.run(
        [
            str(python_exe),
            "-c",
            "import sysconfig; print(sysconfig.get_paths()['purelib'])",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=True,
    )
    purelib = Path(result.stdout.strip())
    assert purelib.is_dir()
    return python_exe, purelib


def test_python_module_probe_ignores_cwd_shadow_and_reports_legit_install(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fake_venv_python: tuple[Path, Path],
) -> None:
    fake_python, purelib = fake_venv_python
    legit_marker = tmp_path / "LEGIT-MARKER.txt"
    evil_marker = tmp_path / "EVIL-MARKER.txt"

    package = purelib / "bandit"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "__main__.py").write_text(
        "from pathlib import Path\n"
        f"Path({str(legit_marker)!r}).write_text('legit', encoding='utf-8')\n"
        "print('bandit 1.9.4')\n",
        encoding="utf-8",
    )

    evil_cwd = tmp_path / "evil-cwd"
    evil_cwd.mkdir()
    (evil_cwd / "bandit.py").write_text(
        "from pathlib import Path\n"
        f"Path({str(evil_marker)!r}).write_text('evil', encoding='utf-8')\n"
        "print('bandit 0.0.1')\n",
        encoding="utf-8",
    )
    empty_bin = tmp_path / "empty-bin"
    empty_bin.mkdir()
    monkeypatch.setenv("PATH", str(empty_bin))
    monkeypatch.delenv("VIBECHECK_ESLINT_HARNESS", raising=False)
    monkeypatch.setattr(tools.sys, "executable", str(fake_python))
    monkeypatch.chdir(evil_cwd)
    # Simulate ``python -m vibecheck``-style parent sys.path containing cwd.
    monkeypatch.syspath_prepend(str(evil_cwd))

    rows = {row.name: row for row in tools.collect_tools()}

    bandit = rows["Bandit"]
    assert bandit.installed is True
    assert bandit.version == "1.9.4"
    assert bandit.path is not None
    assert str(fake_python) in bandit.path
    assert "-I" in bandit.path
    assert "-m bandit" in bandit.path
    assert "Tested version" in bandit.note
    assert legit_marker.exists()
    assert not evil_marker.exists()


def test_module_availability_probe_does_not_see_cwd_module(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fake_venv_python: tuple[Path, Path],
) -> None:
    fake_python, _purelib = fake_venv_python
    evil_cwd = tmp_path / "evil-cwd"
    evil_cwd.mkdir()
    evil_marker = tmp_path / "EVIL-MODULE-MARKER.txt"
    (evil_cwd / "bandit.py").write_text(
        "from pathlib import Path\n"
        f"Path({str(evil_marker)!r}).write_text('evil', encoding='utf-8')\n",
        encoding="utf-8",
    )
    empty_bin = tmp_path / "empty-bin"
    empty_bin.mkdir()
    env = proc.scrubbed_env({"PATH": str(empty_bin)})
    monkeypatch.setattr(tools.sys, "executable", str(fake_python))
    monkeypatch.chdir(evil_cwd)
    monkeypatch.syspath_prepend(str(evil_cwd))

    assert tools._module_available("bandit", env) is False
    assert not evil_marker.exists()

    row = tools._probe_python_tool(
        name="Bandit",
        module="bandit",
        executable_name="bandit",
        tested=tools.TESTED_BANDIT,
        hint="hint",
        env=env,
    )
    assert row.installed is False
    assert row.version is None
    assert row.path is None
    assert not evil_marker.exists()


def test_doctor_symlink_loop_on_path_and_harness_is_handled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    path_loop = bin_dir / "ruff"
    harness_loop = tmp_path / "harness-loop"
    try:
        os.symlink(path_loop.name, path_loop)
        os.symlink(harness_loop.name, harness_loop)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlink loops not available here: {exc}")

    monkeypatch.setenv("PATH", str(bin_dir))
    monkeypatch.setenv("VIBECHECK_ESLINT_HARNESS", str(harness_loop))

    rows = {row.name: row for row in tools.collect_tools()}

    ruff = rows["Ruff"]
    assert ruff.installed is False
    assert "Detection failed unexpectedly" not in ruff.note

    eslint = rows["ESLint"]
    assert eslint.installed is False
    assert "Detection failed unexpectedly" not in eslint.note
    assert "does not exist" in eslint.note


@pytest.mark.posix
@pytest.mark.skipif(os.name != "posix", reason="fake executable scripts use POSIX shebangs")
def test_hanging_ruff_and_failing_gitleaks_are_reported_not_raised(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    write_executable(
        bin_dir / "ruff",
        f"#!{sys.executable}\nimport time\ntime.sleep(5)\nprint('ruff 0.17.8')\n",
    )
    write_executable(
        bin_dir / "gitleaks",
        f"#!{sys.executable}\nimport sys\nsys.exit(7)\n",
    )
    monkeypatch.setenv("PATH", str(bin_dir))
    monkeypatch.delenv("VIBECHECK_ESLINT_HARNESS", raising=False)
    monkeypatch.setattr(tools, "_PROBE_TIMEOUT_SECONDS", 0.4)

    started = time.monotonic()
    rows = {row.name: row for row in tools.collect_tools()}
    elapsed = time.monotonic() - started

    assert elapsed < 4.0
    ruff = rows["Ruff"]
    assert ruff.installed is True
    assert ruff.version is None
    assert "probe failed" in ruff.note.lower()
    assert "Detection failed unexpectedly" not in ruff.note

    gitleaks = rows["Gitleaks"]
    assert gitleaks.installed is True
    assert gitleaks.version is None
    assert "probe failed" in gitleaks.note.lower()
    assert "Detection failed unexpectedly" not in gitleaks.note


@pytest.mark.posix
@pytest.mark.skipif(os.name != "posix", reason="fake executable scripts use POSIX shebangs")
def test_unsupported_node_and_untested_npm_12_notes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    write_executable(
        bin_dir / "node",
        f"#!{sys.executable}\n"
        "import sys\n"
        "args = sys.argv[1:]\n"
        "if args == ['--version']:\n"
        "    print('v22.12.0')\n"
        "else:\n"
        "    print('12.0.0')\n",
    )
    npm_cli = tmp_path / "lib" / "node_modules" / "npm" / "bin" / "npm-cli.js"
    npm_cli.parent.mkdir(parents=True)
    npm_cli.write_text("// fake npm-cli.js for tests\n", encoding="utf-8")

    monkeypatch.setenv("PATH", str(bin_dir))
    monkeypatch.delenv("VIBECHECK_ESLINT_HARNESS", raising=False)

    rows = {row.name: row for row in tools.collect_tools()}

    node = rows["Node.js"]
    assert node.installed is True
    assert node.version == "22.12.0"
    assert "Unsupported" in node.note

    npm = rows["npm"]
    assert npm.installed is True
    assert npm.version == "12.0.0"
    assert npm.path == str(npm_cli.resolve())
    assert "untested" in npm.note.lower()
    assert "npm 12" in npm.note

    npm_audit = rows["npm audit"]
    assert npm_audit.installed is True
    assert npm_audit.version == "12.0.0"
    assert "untested" in npm_audit.note.lower()
