"""Safe git command helpers for diff snapshots."""

from __future__ import annotations

import os
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from vibecheck._diff_parse import _decode
from vibecheck.config import ConfigError

GIT_TIMEOUT_SECONDS: Final[float] = 30.0


_SAFE_GIT_CONFIG: tuple[tuple[str, str], ...] = (
    ("core.fsmonitor", "false"),
    ("core.untrackedCache", "false"),
    ("core.pager", "cat"),
    ("core.quotePath", "false"),
    ("core.attributesFile", os.devnull),
    ("maintenance.auto", "false"),
    ("gc.auto", "0"),
    ("protocol.ext.allow", "never"),
)

_DROPPED_GIT_ENV = frozenset(
    {
        "GIT_EXTERNAL_DIFF",
        "GIT_DIFF_OPTS",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_KEY_0",
        "GIT_CONFIG_VALUE_0",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "GIT_SSH_COMMAND",
    }
)
@dataclass(frozen=True, slots=True)
class _GitResult:
    returncode: int
    stdout: bytes
    stderr: bytes
    truncated: bool = False


def _safe_git_env() -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if key not in _DROPPED_GIT_ENV}
    env.update(
        {
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_ATTR_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_PAGER": "cat",
            "LC_ALL": "C",
            "LANG": "C",
        }
    )
    return env


def _git_prefix(extra_config: Sequence[tuple[str, str]] = ()) -> list[str]:
    prefix = ["git", "--no-pager"]
    for key, value in (*_SAFE_GIT_CONFIG, *extra_config):
        prefix.extend(["-c", f"{key}={value}"])
    return prefix



def _validate_ref(base_ref: str) -> str:
    ref = (base_ref or "").strip()
    if not ref or len(ref) > 256 or ref.startswith("-"):
        raise ConfigError("invalid git base reference")
    if any(character.isspace() or ord(character) < 32 for character in ref):
        raise ConfigError("invalid git base reference")
    if ":" in ref:
        raise ConfigError("invalid git base reference")
    return ref


def _ensure_git_repository(root: Path) -> None:
    result = _run_git_seam()(root, ["rev-parse", "--git-dir"], max_bytes=4096, timeout=10.0)
    if result.returncode != 0:
        raise ConfigError("target is not a git repository")


def _verify_commit_ref(root: Path, base_ref: str) -> None:
    result = _run_git_seam()(
        root,
        ["rev-parse", "--verify", "--quiet", f"{base_ref}^{{commit}}"],
        max_bytes=4096,
        timeout=10.0,
    )
    if result.returncode != 0 or not result.stdout.strip():
        raise ConfigError("unknown git base reference")


def _filter_config_overrides(root: Path) -> tuple[tuple[str, str], ...]:
    result = _run_git_seam()(
        root,
        ["config", "--name-only", "--get-regexp", r"^filter\."],
        max_bytes=65_536,
        timeout=10.0,
    )
    if result.returncode == 1:
        return ()
    if result.returncode != 0 or result.truncated:
        raise ConfigError("could not inspect git filter configuration safely")
    drivers: list[str] = []
    for raw in _decode(result.stdout).splitlines():
        match = re.match(
            r"^filter\.(.+)\.(?:clean|smudge|process|required)$",
            raw,
            re.IGNORECASE,
        )
        if match is not None:
            drivers.append(match.group(1))
    overrides: list[tuple[str, str]] = []
    for driver in dict.fromkeys(drivers):
        overrides.extend(
            [
                (f"filter.{driver}.clean", ""),
                (f"filter.{driver}.smudge", ""),
                (f"filter.{driver}.process", ""),
                (f"filter.{driver}.required", "false"),
            ]
        )
    return tuple(overrides)




def _run_git_seam():
    from vibecheck import diff as diff_module
    return diff_module._run_git
