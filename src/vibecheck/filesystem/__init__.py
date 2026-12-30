"""Bounded, read-only snapshot of a target tree."""

from __future__ import annotations

from vibecheck.filesystem.builder import build_file_index
from vibecheck.filesystem.index import FileIndex, SourceFile
from vibecheck.filesystem.safety import ScanInterrupted

__all__ = [
    "FileIndex",
    "ScanInterrupted",
    "SourceFile",
    "build_file_index",
]
