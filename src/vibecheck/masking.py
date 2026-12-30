"""Compatibility shim for the v1 masking helpers.

The implementation lives in :mod:`vibecheck.redaction` so every output path
masks secrets in exactly the same way.
"""

from __future__ import annotations

from vibecheck.redaction import mask_secret, redact_text


def mask_quoted_secrets(text: str) -> str:
    """Mask credentials inside scanner messages using the shared redactor."""
    return redact_text(text)


__all__ = ["mask_quoted_secrets", "mask_secret"]
