"""Filtered, copy-only project staging for external text scanners.

Gitleaks and Semgrep never read the scanned project directly: they run against
a fresh temporary copy containing only regular, non-excluded project files.
This module creates that copy outside the scanned project, refuses to follow
symlinks, enforces hard size/count caps, and cleans up completely on failure so
no partial or unlabelled stage is ever left behind.
"""

from __future__ import annotations

import contextlib
import os
import re
import stat
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from . import paths

__all__ = [
    "MAX_FILES",
    "MAX_TOTAL_BYTES",
    "MAX_FILE_BYTES",
    "StageError",
    "StageResult",
    "stage_project",
    "project_relative_from_stage",
]

MAX_FILES = 2000
MAX_TOTAL_BYTES = 100 * 1024 * 1024  # 100 MiB
MAX_FILE_BYTES = 5 * 1024 * 1024  # 5 MiB

_READ_CHUNK_BYTES = 65_536

_EXCLUDED_DIR_NAMES = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "dist",
        "build",
        ".next",
        ".tox",
        ".eggs",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "htmlcov",
        "coverage",
        ".cache",
        ".nuxt",
        ".turbo",
        ".parcel-cache",
    }
)

_EXCLUDED_FILE_NAMES = frozenset(
    {
        ".gitleaks.toml",
        ".gitleaksignore",
        ".semgrepignore",
        ".semgrep.yml",
        ".semgrep.yaml",
        ".coverage",
    }
)

_DRIVE_RE = re.compile(r"^[A-Za-z]:")

_MSG_LIMIT = "The project is too large to prepare a safe copy for this scanner."
_MSG_DESTINATION_UNSAFE = "The staging folder could not be created in a safe location."
_MSG_UNREADABLE = "A project file could not be read while preparing the scanner copy."


class StageError(Exception):
    """A staging failure with a fixed, safe generic reason."""

    reason_code: str
    reason: str

    def __init__(self, reason_code: str, reason: str) -> None:
        self.reason_code = reason_code
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True)
class StageResult:
    """Summary of a completed staged copy."""

    path: Path
    file_count: int
    total_bytes: int


def _unsafe_destination() -> StageError:
    return StageError("stage_destination_unsafe", _MSG_DESTINATION_UNSAFE)


def _lexically_within(candidate: Path, root: Path) -> bool:
    try:
        candidate_text = os.path.abspath(os.fspath(candidate))
        root_text = os.path.abspath(os.fspath(root))
        common = os.path.commonpath([candidate_text, root_text])
    except (OSError, RuntimeError, ValueError):
        return True
    return os.path.normcase(common) == os.path.normcase(root_text)


def _validate_project_root(project_root: Path) -> Path:
    try:
        project = Path(project_root)
        resolved = project.resolve(strict=True)
    except (OSError, RuntimeError, ValueError, TypeError):
        raise _unsafe_destination() from None
    try:
        if not resolved.is_dir():
            raise _unsafe_destination()
    except OSError:
        raise _unsafe_destination() from None
    return resolved


def _validate_destination(project_root: Path, destination: Path) -> Path:
    try:
        raw = os.fspath(destination)
    except TypeError:
        raise _unsafe_destination() from None
    if not isinstance(raw, str) or not raw or "\x00" in raw:
        raise _unsafe_destination()
    try:
        candidate = Path(raw)
    except (OSError, ValueError):
        raise _unsafe_destination() from None
    if not candidate.is_absolute():
        raise _unsafe_destination()
    try:
        if os.path.lexists(raw):
            raise _unsafe_destination()
    except (OSError, ValueError):
        raise _unsafe_destination() from None
    try:
        resolved = candidate.resolve(strict=False)
    except (OSError, RuntimeError, ValueError):
        raise _unsafe_destination() from None
    try:
        if os.path.lexists(os.fspath(resolved)):
            raise _unsafe_destination()
    except (OSError, ValueError):
        raise _unsafe_destination() from None
    if _lexically_within(candidate, project_root) or paths.is_within(resolved, project_root):
        raise _unsafe_destination()
    parent = resolved.parent
    try:
        if parent == resolved or not parent.is_dir():
            raise _unsafe_destination()
    except OSError:
        raise _unsafe_destination() from None
    return resolved


def _cleanup(path: Path) -> None:
    """Remove a stage we created without following symlinks or relying on os.open."""
    try:
        info = os.lstat(path)
    except OSError:
        return
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
        return

    def remove_directory(directory: Path) -> None:
        try:
            names = os.listdir(directory)
        except OSError:
            return
        for name in names:
            child = directory / name
            try:
                child_info = os.lstat(child)
            except OSError:
                continue
            if stat.S_ISDIR(child_info.st_mode) and not stat.S_ISLNK(child_info.st_mode):
                remove_directory(child)
                with contextlib.suppress(OSError):
                    os.rmdir(child)
            else:
                with contextlib.suppress(OSError):
                    os.unlink(child)

    remove_directory(path)
    with contextlib.suppress(OSError):
        os.rmdir(path)


def _copy_regular_file(
    source: Path,
    destination: Path,
    *,
    current_total: int,
    max_file_bytes: int,
    max_total_bytes: int,
) -> int | None:
    """Copy one regular file with bounded reads; return bytes copied or None to skip."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        source_fd = os.open(source, flags)
    except OSError:
        raise StageError("stage_unreadable", _MSG_UNREADABLE) from None
    try:
        try:
            info = os.fstat(source_fd)
        except OSError:
            raise StageError("stage_unreadable", _MSG_UNREADABLE) from None
        if not stat.S_ISREG(info.st_mode):
            return None
        if info.st_size > max_file_bytes or current_total + info.st_size > max_total_bytes:
            raise StageError("stage_limit_exceeded", _MSG_LIMIT)
        write_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        try:
            destination_fd = os.open(destination, write_flags, 0o600)
        except OSError:
            raise StageError("stage_unreadable", _MSG_UNREADABLE) from None
        try:
            copied = 0
            while True:
                try:
                    chunk = os.read(source_fd, _READ_CHUNK_BYTES)
                except OSError:
                    raise StageError("stage_unreadable", _MSG_UNREADABLE) from None
                if not chunk:
                    break
                copied += len(chunk)
                if copied > max_file_bytes or current_total + copied > max_total_bytes:
                    raise StageError("stage_limit_exceeded", _MSG_LIMIT)
                offset = 0
                while offset < len(chunk):
                    try:
                        written = os.write(destination_fd, chunk[offset:])
                    except OSError:
                        raise StageError("stage_unreadable", _MSG_UNREADABLE) from None
                    if written <= 0:
                        raise StageError("stage_unreadable", _MSG_UNREADABLE)
                    offset += written
            return copied
        finally:
            with contextlib.suppress(OSError):
                os.close(destination_fd)
    finally:
        with contextlib.suppress(OSError):
            os.close(source_fd)


def _copy_tree(
    project_root: Path,
    stage_root: Path,
    *,
    max_files: int,
    max_total_bytes: int,
    max_file_bytes: int,
) -> tuple[int, int]:
    file_count = 0
    total_bytes = 0
    stack: list[tuple[Path, Path]] = [(project_root, stage_root)]
    while stack:
        source_dir, destination_dir = stack.pop()
        try:
            with os.scandir(source_dir) as iterator:
                raw_entries = list(iterator)
        except OSError:
            raise StageError("stage_unreadable", _MSG_UNREADABLE) from None
        entries: list[tuple[str, bool, bool]] = []
        for entry in raw_entries:
            try:
                if entry.is_symlink():
                    continue
                is_dir = entry.is_dir(follow_symlinks=False)
                is_file = entry.is_file(follow_symlinks=False)
            except OSError:
                raise StageError("stage_unreadable", _MSG_UNREADABLE) from None
            if is_dir or is_file:
                entries.append((entry.name, is_dir, is_file))
        entries.sort(key=lambda item: item[0])
        subdirectories: list[tuple[Path, Path]] = []
        for name, is_dir, is_file in entries:
            if is_dir:
                if name.lower() in _EXCLUDED_DIR_NAMES:
                    continue
                destination_subdir = destination_dir / name
                try:
                    destination_subdir.mkdir()
                except OSError:
                    raise StageError("stage_unreadable", _MSG_UNREADABLE) from None
                subdirectories.append((source_dir / name, destination_subdir))
                continue
            if not is_file:
                continue
            if name.lower() in _EXCLUDED_FILE_NAMES:
                continue
            if file_count + 1 > max_files:
                raise StageError("stage_limit_exceeded", _MSG_LIMIT)
            copied = _copy_regular_file(
                source_dir / name,
                destination_dir / name,
                current_total=total_bytes,
                max_file_bytes=max_file_bytes,
                max_total_bytes=max_total_bytes,
            )
            if copied is None:
                continue
            file_count += 1
            total_bytes += copied
        stack.extend(reversed(subdirectories))
    return file_count, total_bytes


def stage_project(
    project_root: Path,
    destination: Path,
    *,
    max_files: int = MAX_FILES,
    max_total_bytes: int = MAX_TOTAL_BYTES,
    max_file_bytes: int = MAX_FILE_BYTES,
) -> StageResult:
    """Copy the filtered project into a brand-new directory outside it.

    Symlinks, non-regular files and excluded directories/files by name are
    skipped. All failures remove the destination and raise :class:`StageError`
    with a fixed generic reason; the scanned project is never modified.
    """
    project = _validate_project_root(project_root)
    stage_root = _validate_destination(project, destination)
    if max_files < 0 or max_total_bytes < 0 or max_file_bytes < 0:
        raise StageError("stage_limit_exceeded", _MSG_LIMIT)

    created = False
    try:
        try:
            stage_root.mkdir()
        except FileExistsError:
            raise _unsafe_destination() from None
        except OSError:
            raise _unsafe_destination() from None
        created = True
        file_count, total_bytes = _copy_tree(
            project,
            stage_root,
            max_files=max_files,
            max_total_bytes=max_total_bytes,
            max_file_bytes=max_file_bytes,
        )
    except StageError:
        if created:
            _cleanup(stage_root)
        raise
    except OSError:
        if created:
            _cleanup(stage_root)
        raise StageError("stage_unreadable", _MSG_UNREADABLE) from None
    except BaseException:
        if created:
            _cleanup(stage_root)
        raise
    return StageResult(path=stage_root, file_count=file_count, total_bytes=total_bytes)


def _has_symlink_component(stage: Path, parts: Sequence[str]) -> bool:
    current = stage
    for part in parts:
        current = current / part
        try:
            if current.is_symlink():
                return True
        except OSError:
            return True
    return False


def _is_existing_staged_file(stage: Path, parts: Sequence[str]) -> bool:
    if not parts or _has_symlink_component(stage, parts):
        return False
    candidate = stage.joinpath(*parts)
    try:
        if not paths.is_within(candidate, stage):
            return False
        resolved = candidate.resolve(strict=True)
        if resolved == stage or not paths.is_within(resolved, stage):
            return False
        info = os.lstat(candidate)
    except (OSError, RuntimeError, ValueError):
        return False
    return stat.S_ISREG(info.st_mode)


def _same_stage_name(left: str, right: str) -> bool:
    if os.name == "nt":
        return left.casefold() == right.casefold()
    return left == right


def _relative_parts(text: str) -> list[str] | None:
    raw_parts = text.split("/")
    if any(part == ".." for part in raw_parts):
        return None
    parts = [part for part in raw_parts if part not in ("", ".")]
    if not parts or _DRIVE_RE.match(parts[0]):
        return None
    if os.name == "nt" and any(":" in part for part in parts):
        return None
    return parts


def _absolute_parts(stage: Path, text: str) -> list[str] | None:
    try:
        candidate = Path(text)
    except (TypeError, ValueError):
        return None
    if not candidate.is_absolute():
        return None
    if any(part == ".." for part in candidate.parts):
        return None
    try:
        lexical_relative = candidate.relative_to(stage)
    except ValueError:
        lexical_relative = None
    if lexical_relative is not None:
        lexical_parts = [part for part in lexical_relative.parts if part not in ("", ".")]
        if any(part == ".." for part in lexical_parts):
            return None
        if _has_symlink_component(stage, lexical_parts):
            return None
    try:
        resolved = candidate.resolve(strict=False)
    except (OSError, RuntimeError, ValueError):
        return None
    if resolved == stage or not paths.is_within(resolved, stage):
        return None
    try:
        relative = resolved.relative_to(stage)
    except ValueError:
        return None
    parts = list(relative.parts)
    if not parts or any(part in {"", ".", ".."} for part in parts):
        return None
    if _has_symlink_component(stage, parts):
        return None
    return parts


def _map_stage_parts(stage: Path, parts: list[str]) -> list[str] | None:
    if not parts or any(part in {"", ".", ".."} for part in parts):
        return None
    if os.name == "nt" and any(":" in part for part in parts):
        return None
    if _has_symlink_component(stage, parts):
        return None
    candidate = stage.joinpath(*parts)
    try:
        resolved = candidate.resolve(strict=False)
    except (OSError, RuntimeError, ValueError):
        return None
    if resolved == stage or not paths.is_within(resolved, stage):
        return None
    stage_name = stage.name
    if len(parts) > 1 and stage_name and _same_stage_name(parts[0], stage_name):
        try:
            direct_exists = os.path.lexists(os.fspath(candidate))
        except (OSError, ValueError):
            return None
        if not direct_exists:
            stripped = parts[1:]
            if _is_existing_staged_file(stage, stripped):
                return stripped
            return None
    return parts


def project_relative_from_stage(stage_root: Path, reported_path: object) -> str | None:
    """Map a scanner-reported stage path to a safe project-relative POSIX path.

    Accepts an absolute path inside *stage_root* or a stage-relative path.
    Rejects unsupported value types, empty/NUL paths, drive/UNC/absolute
    escapes, ``..`` segments and symlink components. Returns ``None`` instead
    of exposing any absolute stage path.
    """
    if isinstance(reported_path, str):
        reported_text = reported_path
    elif isinstance(reported_path, os.PathLike):
        try:
            converted = os.fspath(reported_path)
        except TypeError:
            return None
        if not isinstance(converted, str):
            return None
        reported_text = converted
    else:
        return None
    if not reported_text or "\x00" in reported_text:
        return None
    try:
        raw_stage = os.fspath(stage_root)
    except TypeError:
        return None
    if not isinstance(raw_stage, str) or not raw_stage or "\x00" in raw_stage:
        return None
    try:
        stage = Path(raw_stage).resolve(strict=True)
        if not stage.is_dir():
            return None
    except (OSError, RuntimeError, ValueError):
        return None

    text = reported_text.replace("\\", "/")
    is_drive = bool(_DRIVE_RE.match(text))
    if text.startswith("/") or is_drive:
        if is_drive:
            if os.name != "nt":
                return None
            try:
                if not Path(text).is_absolute():
                    return None
            except (OSError, ValueError, TypeError):
                return None
        parts = _absolute_parts(stage, text)
    else:
        parts = _relative_parts(text)
    if parts is None:
        return None
    mapped = _map_stage_parts(stage, parts)
    if mapped is None:
        return None
    return "/".join(mapped)
