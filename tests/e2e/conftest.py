"""Shared helpers for end-to-end subprocess tests."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = REPO_ROOT / "src"
INTEGRATION_FIXTURES = REPO_ROOT / "tests" / "fixtures" / "integration"


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return REPO_ROOT


@pytest.fixture(scope="session")
def integration_fixtures() -> Path:
    return INTEGRATION_FIXTURES


@pytest.fixture
def cli_env(tmp_path: Path) -> dict[str, str]:
    """A deterministic environment with no external scanner binaries on PATH."""
    empty_bin = tmp_path / "empty-bin"
    empty_bin.mkdir(exist_ok=True)
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    return {
        "PATH": str(empty_bin),
        "PYTHONPATH": str(SRC_ROOT),
        "HOME": str(home),
        "XDG_CACHE_HOME": str(tmp_path / "cache"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
    }


@pytest.fixture
def run_cli(cli_env, tmp_path):
    """Run ``python -m vibecheck`` in a subprocess and capture both streams."""

    def _run(
        *args: object,
        cwd: Path | str | None = None,
        env: dict[str, str] | None = None,
        input_text: str | None = None,
        timeout: float = 120.0,
    ) -> subprocess.CompletedProcess[str]:
        run_env = dict(cli_env)
        if env:
            run_env.update(env)
        return subprocess.run(
            [sys.executable, "-m", "vibecheck", *(str(arg) for arg in args)],
            cwd=str(cwd if cwd is not None else tmp_path),
            env=run_env,
            input=input_text,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )

    return _run


@pytest.fixture
def tree_snapshot():
    """Return a deterministic path/content snapshot of a directory tree."""

    def _snapshot(root: Path) -> dict[str, bytes]:
        return {
            path.relative_to(root).as_posix(): path.read_bytes()
            for path in sorted(root.rglob("*"))
            if path.is_file()
        }

    return _snapshot
