"""Shared redaction canonicalization for source-derived graph values."""

from __future__ import annotations

import re
from pathlib import PurePosixPath
from typing import Final

from vibecheck.redaction import redact_text

_MACHINE_PATH_PREFIX: Final[re.Pattern[str]] = re.compile(r"^(?:[A-Za-z]:/|/)")


def canonical_graph_text(text: str, *, limit: int | None = None) -> str:
    """Return redacted text suitable for persistence in graph models."""
    cleaned = redact_text(text).strip()
    if limit is not None:
        return cleaned[:limit]
    return cleaned


def public_target_label(target: object) -> str:
    """Return a redacted, machine-path-free label for a scanned target."""
    raw = canonical_graph_text(str(target)).replace("\\", "/")
    if not raw or raw == ".":
        return "."
    if raw.startswith("~") or _MACHINE_PATH_PREFIX.match(raw):
        name = PurePosixPath(raw.rstrip("/")).name
        return canonical_graph_text(name) or "."
    return raw


__all__ = ["canonical_graph_text", "public_target_label"]
