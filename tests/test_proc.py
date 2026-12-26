"""Tests for the safe argv-only subprocess runner."""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest

from vibecheck import proc

SECRET_ENV_VARS = (
    "PIP_INDEX_URL",
    "GITLEAKS_TOKEN",
    "NODE_OPTIONS",
    "AWS_SECRET_ACCESS_KEY",
    "PYTHONPATH",
    "SEMGREP_APP_TOKEN",
    "NPM_CONFIG_REGISTRY",
)


def test_run_captures_stdout_stderr_and_returncode(tmp_path: Path) -> None:
    result = proc.run(
        [
            sys.executable,
            "-c",
            "import sys; sys.stdout.write('hello out'); sys.stderr.write('hello err'); sys.exit(3)",
        ],
        cwd=tmp_path,
        timeout=10,
    )

    assert result.returncode == 3
    assert result.stdout == "hello out"
    assert result.stderr == "hello err"
    assert result.timed_out is False
    assert result.truncated is False


def test_run_passes_shell_metacharacters_literally_without_shell(tmp_path: Path) -> None:
    payload = (
        "a; touch hacked && echo $HOME | cat > hacked.txt & `echo x` %PATH% 'single' \"double\" * ?"
    )
    result = proc.run(
        [sys.executable, "-c", "import sys; sys.stdout.write(sys.argv[1])", payload],
        cwd=tmp_path,
        timeout=10,
    )

    assert result.returncode == 0
    assert result.stdout == payload
    assert result.stderr == ""
    assert list(tmp_path.iterdir()) == []


def test_scrubbed_env_drops_secrets_keeps_basics_and_applies_overrides(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("HOME", "home-value")
    for key in SECRET_ENV_VARS:
        monkeypatch.setenv(key, "secret-value")

    env = proc.scrubbed_env()

    assert env["PATH"] == str(tmp_path)
    assert env["HOME"] == "home-value"
    for key in SECRET_ENV_VARS:
        assert key not in env

    overridden = proc.scrubbed_env(
        {
            "HOME": "/sandbox/home",
            "PIP_INDEX_URL": "https://example.invalid/simple",
            "NPM_CONFIG_CACHE": "/sandbox/npm-cache",
        }
    )
    assert overridden["HOME"] == "/sandbox/home"
    assert overridden["PIP_INDEX_URL"] == "https://example.invalid/simple"
    assert overridden["NPM_CONFIG_CACHE"] == "/sandbox/npm-cache"
    assert overridden["PATH"] == str(tmp_path)


def test_run_uses_scrubbed_env_by_default_and_explicit_env_when_given(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GITLEAKS_TOKEN", "do-not-leak")
    script = (
        "import os; print(os.environ.get('GITLEAKS_TOKEN', 'MISSING')); "
        "print(os.environ.get('MY_EXTRA', 'MISSING'))"
    )

    default_result = proc.run([sys.executable, "-c", script], timeout=10)
    assert default_result.returncode == 0
    assert default_result.stdout.splitlines() == ["MISSING", "MISSING"]

    explicit_result = proc.run(
        [sys.executable, "-c", script],
        timeout=10,
        env=proc.scrubbed_env({"MY_EXTRA": "present"}),
    )
    assert explicit_result.returncode == 0
    assert explicit_result.stdout.splitlines() == ["MISSING", "present"]


def test_run_timeout_kills_process_and_returns_promptly(tmp_path: Path) -> None:
    started = time.monotonic()

    result = proc.run(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        timeout=0.3,
        cwd=tmp_path,
    )

    elapsed = time.monotonic() - started
    assert result.timed_out is True
    assert result.returncode != 0
    assert elapsed < 6.0


@pytest.mark.posix
@pytest.mark.skipif(os.name != "posix", reason="POSIX process-group kill semantics")
def test_run_timeout_kills_child_process_tree(tmp_path: Path) -> None:
    marker = tmp_path / "child-alive.txt"
    child_code = (
        "import sys, time\n"
        "from pathlib import Path\n"
        "time.sleep(0.8)\n"
        f"Path({str(marker)!r}).write_text('alive', encoding='utf-8')\n"
    )
    parent_code = (
        "import subprocess, sys, time\n"
        f"subprocess.Popen([sys.executable, '-c', {child_code!r}])\n"
        "time.sleep(30)\n"
    )
    started = time.monotonic()

    result = proc.run([sys.executable, "-c", parent_code], timeout=0.4, cwd=tmp_path)

    elapsed = time.monotonic() - started
    assert result.timed_out is True
    assert elapsed < 6.0
    time.sleep(1.0)
    assert not marker.exists()


def test_run_output_cap_truncates_stdout_and_stderr(tmp_path: Path) -> None:
    result = proc.run(
        [
            sys.executable,
            "-c",
            "import sys; sys.stdout.write('A' * 200000); sys.stderr.write('B' * 200000)",
        ],
        max_output_bytes=64,
        timeout=10,
        cwd=tmp_path,
    )

    assert result.returncode == 0
    assert result.truncated is True
    assert result.stdout == "A" * 64
    assert result.stderr == "B" * 64


def test_run_output_at_exact_cap_is_not_truncated(tmp_path: Path) -> None:
    result = proc.run(
        [sys.executable, "-c", "import sys; sys.stdout.write('x' * 64)"],
        max_output_bytes=64,
        timeout=10,
        cwd=tmp_path,
    )

    assert result.returncode == 0
    assert result.stdout == "x" * 64
    assert result.stderr == ""
    assert result.truncated is False


@pytest.mark.parametrize("suffix", [".cmd", ".bat", ".CMD", ".BAT"])
def test_run_rejects_windows_command_shims(tmp_path: Path, suffix: str) -> None:
    shim = tmp_path / f"tool{suffix}"
    shim.write_text("@echo off\necho hi\n", encoding="utf-8")

    with pytest.raises(ValueError, match="shim"):
        proc.run([str(shim)])


@pytest.mark.posix
@pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks")
def test_run_rejects_symlink_resolving_to_command_shim(tmp_path: Path) -> None:
    shim = tmp_path / "tool.cmd"
    shim.write_text("@echo off\n", encoding="utf-8")
    wrapper = tmp_path / "tool"
    wrapper.symlink_to(shim)

    with pytest.raises(ValueError, match="shim"):
        proc.run([str(wrapper)])


def test_run_missing_executable_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        proc.run([str(tmp_path / "no-such-executable")])

    with pytest.raises(FileNotFoundError):
        proc.run(
            ["definitely-not-a-real-vibecheck-tool"],
            env=proc.scrubbed_env({"PATH": str(tmp_path)}),
        )


@pytest.mark.parametrize(
    "argv",
    [
        [],
        "echo hi",
        [sys.executable, 123],
        ["", "arg"],
        [sys.executable, "bad\x00arg"],
    ],
)
def test_run_rejects_invalid_argv(argv: object) -> None:
    with pytest.raises(ValueError):
        proc.run(argv)  # type: ignore[arg-type]


def test_run_rejects_invalid_limits() -> None:
    with pytest.raises(ValueError):
        proc.run([sys.executable, "-c", "pass"], timeout=-0.1)
    with pytest.raises(ValueError):
        proc.run([sys.executable, "-c", "pass"], max_output_bytes=-1)


def test_run_default_cwd_is_neutral_and_cannot_import_cwd_module(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    evil_dir = tmp_path / "evil-cwd"
    evil_dir.mkdir()
    marker = tmp_path / "SHADOW-MARKER.txt"
    shadow = evil_dir / "shadow_mod_xyz.py"
    shadow.write_text(
        "from pathlib import Path\n"
        f"Path({str(marker)!r}).write_text('pwned', encoding='utf-8')\n"
        "print('shadow ran')\n",
        encoding="utf-8",
    )
    before = sorted(path.name for path in evil_dir.iterdir())
    monkeypatch.chdir(evil_dir)

    shadow_result = proc.run([sys.executable, "-m", "shadow_mod_xyz"], timeout=10)
    assert shadow_result.returncode != 0
    assert not marker.exists()

    cwd_result = proc.run(
        [sys.executable, "-c", "import os; print(os.getcwd())"],
        timeout=10,
    )
    assert cwd_result.returncode == 0
    printed = Path(cwd_result.stdout.strip())
    assert printed.is_absolute()
    assert printed.resolve() != evil_dir.resolve()
    assert evil_dir.resolve() not in printed.resolve().parents
    assert not printed.exists()
    assert sorted(path.name for path in evil_dir.iterdir()) == before


def test_run_neutral_cwd_is_cleaned_up_when_spawn_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    evil_dir = tmp_path / "evil-cwd"
    evil_dir.mkdir()
    monkeypatch.chdir(evil_dir)
    observed_cwds: list[str] = []

    def failing_popen(*args: object, **kwargs: object) -> object:
        observed_cwds.append(str(kwargs["cwd"]))
        raise OSError("simulated spawn failure")

    monkeypatch.setattr(proc.subprocess, "Popen", failing_popen)

    with pytest.raises(OSError, match="simulated spawn failure"):
        proc.run([sys.executable, "-c", "pass"], timeout=10)

    assert len(observed_cwds) == 1
    neutral = Path(observed_cwds[0])
    assert neutral.is_absolute()
    assert neutral.resolve() != evil_dir.resolve()
    assert evil_dir.resolve() not in neutral.resolve().parents
    assert not neutral.exists()


@pytest.mark.parametrize("bad_cwd", ["relative-dir", ".", "", b"/tmp", 123])
def test_run_rejects_relative_or_non_string_cwd(bad_cwd: object) -> None:
    with pytest.raises(ValueError):
        proc.run([sys.executable, "-c", "pass"], cwd=bad_cwd)  # type: ignore[arg-type]


def test_run_rejects_missing_or_non_directory_cwd(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        proc.run([sys.executable, "-c", "pass"], cwd=tmp_path / "missing")

    not_dir = tmp_path / "file.txt"
    not_dir.write_text("x", encoding="utf-8")
    with pytest.raises(FileNotFoundError):
        proc.run([sys.executable, "-c", "pass"], cwd=not_dir)


def test_run_explicit_absolute_cwd_is_used(tmp_path: Path) -> None:
    result = proc.run(
        [sys.executable, "-c", "import os; print(os.getcwd())"],
        cwd=tmp_path,
        timeout=10,
    )
    assert result.returncode == 0
    assert Path(result.stdout.strip()).resolve() == tmp_path.resolve()


def make_symlink_loop(link: Path) -> None:
    try:
        os.symlink(link.name, link)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlink loops not available here: {exc}")


def test_run_symlink_loop_cwd_and_executable_are_rejected_cleanly(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    loop = root / "loop"
    make_symlink_loop(loop)

    with pytest.raises((FileNotFoundError, ValueError)):
        proc.run([sys.executable, "-c", "pass"], cwd=loop)

    with pytest.raises((FileNotFoundError, ValueError)):
        proc.run([str(loop)], cwd=tmp_path)
