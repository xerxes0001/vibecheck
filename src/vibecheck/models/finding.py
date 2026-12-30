"""Finding model and stable fingerprint helpers."""

from __future__ import annotations

import hashlib
import re
import unicodedata
from dataclasses import dataclass
from typing import Final

from vibecheck.models.enums import (
    FINGERPRINT_VERSION,
    Confidence,
    FindingCategory,
    Severity,
)

MAX_ANCHOR_CHARS: Final[int] = 1024
NO_ANCHOR: Final[str] = "<no-anchor>"

_SAFE_FRAGMENT = re.compile(r"[^A-Za-z0-9_.-]+")
_WHITESPACE = re.compile(r"\s+")
_DOT_PREFIX = "./"
_CONTROL_CATEGORIES = frozenset({"Cc", "Cf"})


def safe_rule_fragment(value: str | None) -> str:
    """Return a stable, delimiter-safe fragment for a rule or tool name."""
    cleaned = _SAFE_FRAGMENT.sub("-", (value or "").strip()).strip("-")
    return cleaned or "unknown"


def default_canonical_rule_id(tool: str | None, rule: str | None) -> str:
    """Fallback canonical ID for rules without a curated alias."""
    return f"{safe_rule_fragment(tool or 'unknown')}.{safe_rule_fragment(rule or 'rule')}"


def normalize_relative_path(path: str | None) -> str | None:
    """Normalize a root-relative path to POSIX form without a leading `./`."""
    if path is None:
        return None
    text = str(path).strip().replace("\\", "/")
    if not text:
        return None
    while text.startswith(_DOT_PREFIX):
        text = text[len(_DOT_PREFIX) :]
    while "//" in text:
        text = text.replace("//", "/")
    if text.endswith("/") and text != "/":
        text = text.rstrip("/")
    if text in {"", "."}:
        return None
    return text


def _strip_control(text: str) -> str:
    return "".join(
        ch for ch in text if unicodedata.category(ch) not in _CONTROL_CATEGORIES
    )


def normalize_code_anchor(snippet: str, *, symbol: str | None = None) -> str:
    """Turn a symbol or snippet into the stable anchor used in fingerprints."""
    raw = symbol if symbol and symbol.strip() else snippet or ""
    cleaned = _WHITESPACE.sub(" ", _strip_control(raw)).strip()
    if not cleaned:
        return NO_ANCHOR
    return cleaned[:MAX_ANCHOR_CHARS]


def fingerprint_for(finding: Finding) -> str:
    """Compute the stable fp1 fingerprint for *finding*."""
    canonical = finding.canonical_rule_id or default_canonical_rule_id(
        finding.tool, finding.rule
    )
    path = normalize_relative_path(finding.file) or "<project>"
    anchor = normalize_code_anchor(finding.snippet, symbol=finding.symbol)
    payload = f"{FINGERPRINT_VERSION}\0{canonical}\0{path}\0{anchor}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def make_finding_id(fingerprint: str) -> str:
    """Return the short human-oriented id for *fingerprint*."""
    return f"vc_{fingerprint[:16]}"


@dataclass(frozen=True, slots=True, kw_only=True)
class Finding:
    """A single issue reported by a scanner or built-in check."""

    id: str = ""
    fingerprint: str = ""
    tool: str = ""
    rule: str = ""
    canonical_rule_id: str = ""
    title: str = ""
    severity: Severity = Severity.FIX_SOON
    confidence: Confidence = Confidence.MEDIUM
    category: FindingCategory = FindingCategory.QUALITY
    file: str | None = None
    line: int | None = None
    end_line: int | None = None
    snippet: str = ""
    symbol: str | None = None
    plain_explanation: str = ""
    what_could_happen: str = ""
    fix_prompt: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "file", normalize_relative_path(self.file))
        if self.line is not None and (
            isinstance(self.line, bool)
            or not isinstance(self.line, int)
            or self.line < 1
        ):
            raise ValueError("line must be a positive integer or None")
        if self.end_line is not None and (
            self.line is None or self.end_line < self.line
        ):
            raise ValueError("end_line must be greater than or equal to line")
        if not self.canonical_rule_id:
            object.__setattr__(
                self,
                "canonical_rule_id",
                default_canonical_rule_id(self.tool, self.rule),
            )
        if not self.fingerprint:
            object.__setattr__(self, "fingerprint", fingerprint_for(self))
        if not self.id:
            object.__setattr__(self, "id", make_finding_id(self.fingerprint))
