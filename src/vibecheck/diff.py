"""Read-only git diff snapshots for verification."""

from __future__ import annotations

import subprocess
import threading
from collections.abc import Sequence
from pathlib import Path
from typing import Final

from vibecheck._diff_git import (
    GIT_TIMEOUT_SECONDS,
    _ensure_git_repository,
    _git_prefix,
    _GitResult,
    _safe_git_env,
)
from vibecheck._diff_models import (
    ChangedFile,
    ChangeStatus,
    DiffHunk,
    DiffLine,
    DiffSnapshot,
)
from vibecheck._diff_parse import _decode, _normalize_git_path
from vibecheck._diff_tree import export_git_tree, read_git_diff
from vibecheck.config import ConfigError

MAX_DIFF_BYTES: Final[int] = 16 * 1024 * 1024
MAX_SOURCE_BYTES: Final[int] = 1_048_576
MAX_UNTRACKED_FILES: Final[int] = 10_000
MAX_UNTRACKED_BYTES: Final[int] = 32 * 1024 * 1024
MAX_BASE_FILES: Final[int] = 50_000


def _run_git(
    root: Path,
    args: Sequence[str],
    *,
    max_bytes: int = MAX_DIFF_BYTES,
    timeout: float = GIT_TIMEOUT_SECONDS,
    extra_config: Sequence[tuple[str, str]] = (),
) -> _GitResult:
    argv = [*_git_prefix(extra_config), "-C", str(root), *args]
    try:
        process = subprocess.Popen(
            argv,
            cwd=root,
            env=_safe_git_env(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except FileNotFoundError as error:
        raise ConfigError("git is not available") from error
    except OSError as error:
        raise ConfigError("git could not be started") from error

    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    state = {"stdout": 0, "stderr": 0, "truncated": False}
    stderr_limit = 65_536

    def pump(stream: object, chunks: list[bytes], key: str, limit: int) -> None:
        while True:
            chunk = stream.read(65_536)  # type: ignore[attr-defined]
            if not chunk:
                return
            remaining = limit - state[key]
            if remaining <= 0:
                state["truncated"] = True
                process.kill()
                return
            chunks.append(chunk[:remaining])
            state[key] += min(len(chunk), remaining)
            if len(chunk) > remaining:
                state["truncated"] = True
                process.kill()
                return

    stdout_thread = threading.Thread(
        target=pump,
        args=(process.stdout, stdout_chunks, "stdout", max_bytes),
        daemon=True,
    )
    stderr_thread = threading.Thread(
        target=pump,
        args=(process.stderr, stderr_chunks, "stderr", stderr_limit),
        daemon=True,
    )
    stdout_thread.start()
    stderr_thread.start()
    timed_out = False
    try:
        returncode = process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        process.kill()
        returncode = process.wait()
    stdout_thread.join(timeout=2)
    stderr_thread.join(timeout=2)
    if process.stdout is not None:
        process.stdout.close()
    if process.stderr is not None:
        process.stderr.close()
    if timed_out:
        raise ConfigError("git command timed out")
    return _GitResult(
        returncode=returncode,
        stdout=b"".join(stdout_chunks),
        stderr=b"".join(stderr_chunks),
        truncated=bool(state["truncated"]),
    )



def git_relative_prefix(root: Path | str) -> str:
    """Return *root*'s path relative to the repository root, without a trailing slash."""
    root_path = Path(root)
    _ensure_git_repository(root_path)
    result = _run_git(
        root_path,
        ["rev-parse", "--show-prefix"],
        max_bytes=8192,
        timeout=10.0,
    )
    if result.returncode != 0:
        raise ConfigError("could not determine the git repository prefix")
    text = _decode(result.stdout).rstrip("\r\n").removesuffix("/")
    if not text:
        return ""
    normalized = _normalize_git_path(text)
    if normalized is None:
        raise ConfigError("could not determine the git repository prefix")
    return normalized



__all__ = [


    "MAX_DIFF_BYTES",


    "MAX_SOURCE_BYTES",


    "MAX_UNTRACKED_BYTES",


    "ChangeStatus",


    "ChangedFile",


    "DiffHunk",


    "DiffLine",


    "DiffSnapshot",


    "export_git_tree",


    "git_relative_prefix",


    "read_git_diff",


]
