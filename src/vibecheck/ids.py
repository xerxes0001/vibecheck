"""Deterministic finding identifiers for VibeCheck."""

from __future__ import annotations

import hashlib

__all__ = ["finding_id"]


def finding_id(rule: str, file: str, line: int, title: str, category: str = "") -> str:
    """Return a stable ``vc-`` identifier for one finding.

    The identifier is the first 10 lowercase hex characters of SHA-256 over
    the rule, relative file, line, and either the category (when given) or the
    title, separated by unit separators. It contains no source text or secrets.
    """
    key = "\x1f".join((rule, file, str(line), category or title))
    digest = hashlib.sha256(key.encode("utf-8", errors="replace")).hexdigest()
    return f"vc-{digest[:10]}"
