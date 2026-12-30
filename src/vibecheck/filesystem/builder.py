"""Bounded filesystem traversal and snapshot construction."""

from __future__ import annotations

import contextlib
import hashlib
import os
import stat
import threading
import time
from pathlib import Path

from vibecheck.config import VibeCheckConfig
from vibecheck.filesystem.index import FileIndex, SourceFile
from vibecheck.filesystem.safety import (
    _BINARY_SNIFF_BYTES,
    _READ_CHUNK,
    ScanInterrupted,
)
from vibecheck.ignore import IgnoreMatcher, matches_any_pattern


class _StopWalk(Exception):
    """Internal signal that a resource guard ended the traversal."""


class _IndexBuilder:
    def __init__(
        self,
        *,
        root: Path,
        config: VibeCheckConfig,
        matcher: IgnoreMatcher,
        deadline_monotonic: float | None,
        cancel_event: threading.Event | None,
    ) -> None:
        self.root = root
        self.config = config
        self.matcher = matcher
        self.deadline_monotonic = deadline_monotonic
        self.cancel_event = cancel_event
        self.files: list[SourceFile] = []
        self.warnings: list[str] = []
        self.ignored_count = 0
        self.total_bytes = 0
        self.incomplete = False

    def check_deadline(self) -> None:
        if self.cancel_event is not None and self.cancel_event.is_set():
            raise ScanInterrupted(timed_out=False)
        if (
            self.deadline_monotonic is not None
            and time.monotonic() >= self.deadline_monotonic
        ):
            raise ScanInterrupted(timed_out=True)

    def warn(self, message: str) -> None:
        self.warnings.append(message)

    def scan(self, target: Path) -> FileIndex:
        if target.is_symlink():
            self.warn("skipped a symbolic link target")
            self.incomplete = True
            return self.finish()
        if target.is_dir():
            root = target.resolve()
            self.root = root
            with contextlib.suppress(_StopWalk):
                self.walk(root, "")
            return self.finish(single_file=None)

        try:
            stat_result = target.stat()
        except OSError:
            self.warn("skipped an unreadable entry")
            self.incomplete = True
            return self.finish()
        if not stat.S_ISREG(stat_result.st_mode):
            self.warn("skipped a special file")
            self.incomplete = True
            return self.finish()
        relative = target.name
        with contextlib.suppress(_StopWalk):
            self.add_file(target, relative, stat_result)
        return self.finish(single_file=relative)

    def walk(self, directory: Path, prefix: str) -> None:
        stack: list[tuple[str, Path, str, os.stat_result | None]] = [
            ("dir", directory, prefix, None)
        ]
        while stack:
            kind, path, relative, stat_result = stack.pop()
            self.check_deadline()
            if kind == "file":
                if stat_result is None:
                    self.warn("skipped an unreadable entry")
                    self.incomplete = True
                    continue
                self.add_file(path, relative, stat_result)
                continue
            try:
                with os.scandir(path) as iterator:
                    entries = sorted(iterator, key=lambda entry: entry.name)
            except OSError:
                self.warn("skipped a directory that could not be read")
                self.incomplete = True
                continue

            children: list[tuple[str, Path, str, os.stat_result]] = []
            for entry in entries:
                self.check_deadline()
                child_relative = (
                    f"{relative}/{entry.name}" if relative else entry.name
                )
                try:
                    if entry.is_symlink():
                        self.warn("skipped a symbolic link")
                        self.incomplete = True
                        continue
                    child_stat = entry.stat(follow_symlinks=False)
                except OSError:
                    self.warn("skipped an unreadable entry")
                    self.incomplete = True
                    continue
                if stat.S_ISDIR(child_stat.st_mode):
                    if self.matcher.is_ignored(child_relative, is_dir=True):
                        self.ignored_count += 1
                        continue
                    children.append(
                        ("dir", Path(entry.path), child_relative, child_stat)
                    )
                elif stat.S_ISREG(child_stat.st_mode):
                    if self.matcher.is_ignored(child_relative):
                        self.ignored_count += 1
                        continue
                    if self.matcher.includes and not any(
                        matches_any_pattern(child_relative, pattern)
                        for pattern in self.matcher.includes
                    ):
                        self.ignored_count += 1
                        continue
                    children.append(
                        ("file", Path(entry.path), child_relative, child_stat)
                    )
                else:
                    self.warn("skipped a special file")
                    self.incomplete = True
            stack.extend(reversed(children))

    def add_file(
        self,
        path: Path,
        relative: str,
        stat_result: os.stat_result,
    ) -> None:
        if not stat.S_ISREG(stat_result.st_mode):
            self.warn("skipped a special file")
            self.incomplete = True
            return
        if len(self.files) >= self.config.max_files:
            self.incomplete = True
            self.warn("file limit reached; the scan is incomplete")
            raise _StopWalk
        if stat_result.st_size > self.config.max_file_bytes:
            self.incomplete = True
            self.warn("skipped a file over the size limit")
            return
        if self.total_bytes + stat_result.st_size > self.config.max_total_file_bytes:
            self.incomplete = True
            self.warn("total size limit reached; the scan is incomplete")
            raise _StopWalk

        data = self._read_bytes(path, stat_result)
        if data is None:
            return
        if b"\x00" in data[:_BINARY_SNIFF_BYTES]:
            self.warn("skipped a binary file")
            return
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            text = data.decode("utf-8", errors="replace")
            self.warn("replaced invalid UTF-8 bytes in a text file")
        self.total_bytes += len(data)
        self.files.append(
            SourceFile(
                path=path,
                relative=relative,
                size=len(data),
                sha256=hashlib.sha256(data).hexdigest(),
                text=text,
            )
        )

    def _read_bytes(
        self, path: Path, expected: os.stat_result
    ) -> bytes | None:
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        try:
            handle = os.open(path, flags)
        except OSError:
            self.warn("skipped a file that could not be read")
            self.incomplete = True
            return None
        try:
            actual = os.fstat(handle)
            if not stat.S_ISREG(actual.st_mode):
                self.warn("skipped a special file")
                self.incomplete = True
                return None
            if actual.st_size != expected.st_size:
                self.incomplete = True
                self.warn("skipped a file that changed while being read")
                return None
            limit = min(actual.st_size, self.config.max_file_bytes)
            chunks: list[bytes] = []
            remaining = limit + 1
            while remaining > 0:
                self.check_deadline()
                chunk = os.read(handle, min(_READ_CHUNK, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            data = b"".join(chunks)
        finally:
            os.close(handle)
        if len(data) > limit:
            self.incomplete = True
            self.warn("skipped a file that changed while being read")
            return None
        if len(data) != actual.st_size:
            self.incomplete = True
            self.warn("skipped a file that changed while being read")
            return None
        return data

    def finish(self, single_file: str | None = None) -> FileIndex:
        return FileIndex(
            root=self.root,
            files=self.files,
            warnings=self.warnings,
            ignored_count=self.ignored_count,
            total_bytes=self.total_bytes,
            incomplete=self.incomplete,
            deadline_monotonic=self.deadline_monotonic,
            cancel_event=self.cancel_event,
            single_file=single_file,
        )


def build_file_index(
    target: str | Path,
    *,
    config: VibeCheckConfig,
    matcher: IgnoreMatcher,
    deadline_monotonic: float | None = None,
    cancel_event: threading.Event | None = None,
) -> FileIndex:
    """Snapshot *target* (a file or a directory) using the resource guards."""
    target_path = Path(target)
    if not target_path.exists() and not target_path.is_symlink():
        raise FileNotFoundError(f"target does not exist: {target}")
    builder = _IndexBuilder(
        root=target_path.parent.resolve(),
        config=config,
        matcher=matcher,
        deadline_monotonic=deadline_monotonic,
        cancel_event=cancel_event,
    )
    return builder.scan(target_path)
