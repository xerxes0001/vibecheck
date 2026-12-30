"""Diff snapshot data models."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from vibecheck.models import normalize_relative_path


class ChangeStatus(str, Enum):
    """How a path changed relative to the chosen base."""

    ADDED = "added"
    DELETED = "deleted"
    MODIFIED = "modified"
    RENAMED = "renamed"


@dataclass(frozen=True, slots=True, kw_only=True)
class DiffLine:
    """One line inside a unified diff hunk."""

    kind: str
    old_line: int | None
    new_line: int | None
    text: str


@dataclass(frozen=True, slots=True, kw_only=True)
class DiffHunk:
    """One unified-diff hunk with its line range and lines."""

    old_start: int
    old_count: int
    new_start: int
    new_count: int
    lines: tuple[DiffLine, ...] = ()

    @property
    def added_lines(self) -> tuple[DiffLine, ...]:
        return tuple(line for line in self.lines if line.kind == "+")

    @property
    def removed_lines(self) -> tuple[DiffLine, ...]:
        return tuple(line for line in self.lines if line.kind == "-")


@dataclass(frozen=True, slots=True, kw_only=True)
class ChangedFile:
    """All changes touching one repository-relative path."""

    path: str
    old_path: str | None = None
    status: ChangeStatus = ChangeStatus.MODIFIED
    hunks: tuple[DiffHunk, ...] = ()
    new_content: str = ""
    old_content: str = ""
    old_oid: str = ""
    binary: bool = False
    truncated: bool = False

    @property
    def added_lines(self) -> tuple[DiffLine, ...]:
        return tuple(line for hunk in self.hunks for line in hunk.added_lines)

    @property
    def removed_lines(self) -> tuple[DiffLine, ...]:
        return tuple(line for hunk in self.hunks for line in hunk.removed_lines)

    @property
    def added_line_numbers(self) -> frozenset[int]:
        return frozenset(line.new_line for line in self.added_lines if line.new_line is not None)

    @property
    def removed_line_numbers(self) -> frozenset[int]:
        return frozenset(line.old_line for line in self.removed_lines if line.old_line is not None)

    def new_line_for_old(self, old_line: int) -> int | None:
        """Map an old line number to the new file, or ``None`` if it vanished."""
        if old_line < 1:
            return None
        mapping: dict[int, int | None] = {}
        for hunk in self.hunks:
            for line in hunk.lines:
                if line.old_line is not None:
                    mapping[line.old_line] = line.new_line
        if old_line in mapping:
            return mapping[old_line]

        shift = 0
        for hunk in self.hunks:
            if hunk.old_count == 0:
                if old_line <= hunk.old_start:
                    return old_line + shift
                shift += hunk.new_count
                continue
            if old_line < hunk.old_start:
                return old_line + shift
            if old_line < hunk.old_start + hunk.old_count:
                return None
            shift += hunk.new_count - hunk.old_count
        return old_line + shift

    def approx_new_line(self, old_line: int) -> int | None:
        """Nearest plausible new line even when *old_line* itself was deleted."""
        mapped = self.new_line_for_old(old_line)
        if mapped is not None:
            return mapped
        shift = 0
        for hunk in self.hunks:
            if hunk.old_count > 0 and hunk.old_start <= old_line < hunk.old_start + hunk.old_count:
                return max(1, hunk.new_start)
            if hunk.old_count == 0 and old_line <= hunk.old_start:
                return max(1, old_line + shift)
            if hunk.old_start > old_line:
                return max(1, old_line + shift)
            shift += hunk.new_count - hunk.old_count
        return max(1, old_line + shift)


@dataclass(frozen=True, slots=True, kw_only=True)
class DiffSnapshot:
    """A bounded, parsed view of the changes since *base_ref*."""

    base_ref: str = ""
    changed_files: tuple[ChangedFile, ...] = ()
    truncated: bool = False
    warnings: tuple[str, ...] = ()

    def is_empty(self) -> bool:
        return not self.changed_files

    def by_path(self, path: str) -> ChangedFile | None:
        normalized = normalize_relative_path(path)
        if normalized is None:
            return None
        for changed in self.changed_files:
            candidates = [changed.path]
            if changed.old_path:
                candidates.append(changed.old_path)
            for candidate in candidates:
                if candidate == path or candidate == normalized:
                    return changed
                if normalize_relative_path(candidate) == normalized:
                    return changed
        return None


