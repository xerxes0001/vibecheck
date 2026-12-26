"""Filesystem path safety helpers for VibeCheck.

All containment checks resolve both sides (following symlinks) before
comparing, so a link inside a project that points outside is never treated as
inside, and a path inside the project can never be mistaken for an output
location. No function here creates directories; callers decide when and where
to create output directories and must check containment first.
"""

from __future__ import annotations

import contextlib
import os
import tempfile
from pathlib import Path

from .errors import UsageError

StrPath = str | os.PathLike[str]

_BOM = "\ufeff"


def _resolve(path: StrPath) -> Path:
    """Return an absolute, symlink-resolved path.

    Raises ``OSError`` or ``RuntimeError`` when *path* cannot be resolved
    safely (for example because of a symlink loop).
    """
    return Path(path).resolve()


def is_within(path: StrPath, root: StrPath) -> bool:
    """Return True when resolved *path* equals or is a descendant of *root*.

    Uses ``os.path.commonpath`` on resolved paths so different Windows drives
    (which raise ``ValueError``) are reported as "not within" rather than
    crashing. Unresolvable paths, including symlink loops, return False.
    """
    try:
        target = _resolve(path)
        base = _resolve(root)
    except (OSError, RuntimeError, ValueError):
        return False
    try:
        common = os.path.commonpath([os.fspath(target), os.fspath(base)])
    except ValueError:
        return False
    return os.path.normcase(common) == os.path.normcase(os.fspath(base))


def ensure_outside(path: StrPath, root: StrPath) -> Path:
    """Return resolved *path*, raising ``UsageError`` if it lies inside *root*.

    Equal to *root* counts as inside. The returned path may or may not exist.
    ``UsageError`` is also raised when *path* or *root* cannot be resolved
    safely (for example because of a symlink loop).
    """
    try:
        resolved = _resolve(path)
    except (OSError, RuntimeError, ValueError) as exc:
        raise UsageError(
            f"Refusing to use a location that cannot be resolved safely: {path}"
        ) from exc
    try:
        root_resolved = _resolve(root)
    except (OSError, RuntimeError, ValueError) as exc:
        raise UsageError(
            f"Refusing to compare against a folder that cannot be resolved safely: {root}"
        ) from exc
    if is_within(resolved, root_resolved):
        raise UsageError(
            f"Refusing to use a location inside the scanned folder: {resolved} "
            f"is within {root_resolved}. Choose a folder outside the scanned project."
        )
    return resolved


def atomic_write_text(path: StrPath, text: str, *, encoding: str = "utf-8") -> None:
    """Atomically write *text* to *path* using a temp file in the same folder.

    The parent directory of *path* must already exist (``FileNotFoundError``
    otherwise); callers create and validate output directories first. The
    temporary file is removed if anything fails, and ``os.replace`` swaps the
    finished file into place. Newlines are written as ``\\n``.
    """
    target = Path(path)
    parent = target.parent
    if not parent.is_dir():
        raise FileNotFoundError(f"Output directory does not exist: {parent}")
    fd, tmp_name = tempfile.mkstemp(dir=os.fspath(parent), prefix=f".{target.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding=encoding, newline="\n") as handle:
            fd = -1
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, os.fspath(target))
    except BaseException:
        if fd != -1:
            with contextlib.suppress(OSError):
                os.close(fd)
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise


def read_text_bounded(path: StrPath, max_bytes: int = 1_000_000) -> str:
    """Read at most *max_bytes* from *path* and return it as text.

    Raises ``ValueError`` if the file is larger than *max_bytes*. Bytes are
    decoded as UTF-8 with invalid sequences replaced (``errors="replace"``);
    one leading UTF-8 BOM is removed if present. ``OSError`` propagates.
    """
    if max_bytes < 0:
        raise ValueError("max_bytes must be non-negative")
    with open(path, "rb") as handle:
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"File exceeds the {max_bytes}-byte read limit: {path}")
    text = data.decode("utf-8", errors="replace")
    if text.startswith(_BOM):
        text = text[len(_BOM) :]
    return text


def to_posix_rel(path: StrPath, root: StrPath) -> str:
    """Return *path* relative to *root* as a forward-slash POSIX string.

    Both sides are resolved first. Raises ``ValueError`` if *path* is not
    inside *root* (equal to *root* yields ``"."``) or if either path cannot be
    resolved safely (for example a symlink loop).
    """
    try:
        target = _resolve(path)
        base = _resolve(root)
    except (OSError, RuntimeError, ValueError) as exc:
        raise ValueError(f"Path {path} cannot be resolved relative to {root}: {exc}") from exc
    if not is_within(target, base):
        raise ValueError(f"Path {path} is outside root {root}")
    rel = os.path.relpath(os.fspath(target), os.fspath(base))
    return Path(rel).as_posix()
