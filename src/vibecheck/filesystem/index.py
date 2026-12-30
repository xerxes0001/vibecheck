"""Immutable source snapshot models."""

from __future__ import annotations

import hashlib
import threading
import time
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

from vibecheck.filesystem.safety import ScanInterrupted
from vibecheck.models import normalize_relative_path


@dataclass(frozen=True, slots=True, kw_only=True)
class SourceFile:
    """One readable text file captured during the snapshot phase."""

    path: Path
    relative: str
    size: int
    sha256: str
    text: str


class FileIndex:
    """Immutable snapshot of every text file VibeCheck is allowed to read."""

    def __init__(
        self,
        *,
        root: Path,
        files: Iterable[SourceFile] = (),
        warnings: Iterable[str] = (),
        ignored_count: int = 0,
        total_bytes: int = 0,
        incomplete: bool = False,
        deadline_monotonic: float | None = None,
        cancel_event: threading.Event | None = None,
        single_file: str | None = None,
    ) -> None:
        self.root = root
        self.all_files: tuple[SourceFile, ...] = tuple(
            sorted(files, key=lambda source: source.relative)
        )
        self.warnings: tuple[str, ...] = tuple(dict.fromkeys(warnings))
        self.ignored_count = ignored_count
        self.total_bytes = total_bytes
        self.incomplete = incomplete
        self.deadline_monotonic = deadline_monotonic
        self.cancel_event = cancel_event
        self.single_file = single_file
        self._by_relative = {source.relative: source for source in self.all_files}
        self._content_digest: str | None = None

    def _check_deadline(self) -> None:
        if self.cancel_event is not None and self.cancel_event.is_set():
            raise ScanInterrupted(timed_out=False)
        if (
            self.deadline_monotonic is not None
            and time.monotonic() >= self.deadline_monotonic
        ):
            raise ScanInterrupted(timed_out=True)

    def iter_text(
        self,
        suffixes: Iterable[str],
        max_bytes: int | None = None,
    ) -> Iterator[SourceFile]:
        """Yield indexed files whose suffix matches, in deterministic order."""
        wanted = {suffix.lower() for suffix in suffixes}
        self._check_deadline()
        for source in self.all_files:
            self._check_deadline()
            if wanted and source.path.suffix.lower() not in wanted:
                continue
            if max_bytes is not None and source.size > max_bytes:
                continue
            yield source

    def read(self, relative_path: str) -> SourceFile:
        """Return the indexed file for *relative_path*."""
        self._check_deadline()
        key = normalize_relative_path(relative_path)
        if key is None or key not in self._by_relative:
            raise FileNotFoundError(f"file is not in the snapshot: {relative_path}")
        return self._by_relative[key]

    def digest_for(self, relative_paths: Iterable[str]) -> str:
        """Combine the SHA-256 digests of the named files, order-independently."""
        digests: list[str] = []
        for raw in relative_paths:
            key = normalize_relative_path(raw)
            if key is None:
                continue
            source = self._by_relative.get(key)
            if source is not None:
                digests.append(source.sha256)
        payload = "\0".join(sorted(digests))
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    @property
    def content_digest(self) -> str:
        if self._content_digest is None:
            self._content_digest = self.digest_for(
                source.relative for source in self.all_files
            )
        return self._content_digest

