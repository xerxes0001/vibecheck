"""Secret masking and text sanitisation helpers for VibeCheck.

All snippets, paths, and any scanner-derived replacements pass through these
helpers before reaching reports or logs. The functions are intentionally
conservative: they redact known credential shapes and secret-looking
assignments while leaving ordinary code and prose intact.
"""

from __future__ import annotations

import re
from collections.abc import Callable

__all__ = [
    "REDACTED",
    "mask_line",
    "mask_path",
    "mask_secrets",
    "sanitize_text",
    "strip_control_chars",
]

REDACTED = "[REDACTED]"

# ANSI escape sequences: OSC first (it can contain '[' in its payload), then
# CSI, then the remaining two-character/private escape forms.
_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ANSI_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_ANSI_OTHER_RE = re.compile(r"\x1b[ -/]*[0-~]")

_WHITESPACE_CONTROLS = frozenset({"\t", "\n", "\r", "\v", "\f", "\x85", "\u2028", "\u2029"})

# Known token shapes. Boundaries treat path delimiters such as ``_``, ``-``,
# ``.``, ``/`` and ``\`` as separators while still avoiding matches inside
# ordinary words.
_TOKEN_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9])(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{16,}"),
    re.compile(r"(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{16,}"),
    re.compile(r"(?<![A-Za-z0-9])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"),
    re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}"),
    re.compile(r"(?<![A-Za-z0-9])sk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}"),
    re.compile(r"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,}"),
)

# Documented demo-only values from the sample project must never appear in
# output even without their assignment context. Stored as fragments so this
# source file itself contains no complete credential-looking literal.
_DEMO_ONLY_VALUES: tuple[str, ...] = ("vibecheck-demo-" + "password-" + "123",)

_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
_PEM_HEADER_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")

_URL_CRED_RE = re.compile(r"\b([A-Za-z][A-Za-z0-9+.-]*://)([^\s/@]+)@")

_QUOTED_STRING = r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\''

_DICT_SECRET_RE = re.compile(
    r"(?P<prefix>(?P<kq>[\"'])(?P<key>[A-Za-z_][A-Za-z0-9_-]*)(?P=kq)\s*:\s*)"
    r"(?P<value>" + _QUOTED_STRING + r")"
)

_ASSIGN_SECRET_RE = re.compile(
    r"(?P<prefix>\b(?P<key>[A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*[^=\n]+?)?=(?!=)\s*)"
    r"(?P<value>" + _QUOTED_STRING + r")"
)

_ENV_SECRET_RE = re.compile(
    r"(?m)^(?P<prefix>(?P<key>[A-Z][A-Z0-9_]*)[ \t]*=[ \t]*)"
    r"(?P<value>[^\s\"'#()\[\]{}]+)"
    r"(?P<tail>[ \t]*(?:#.*)?)$"
)

_SECRET_KEY_PARTS: tuple[str, ...] = (
    "PASSWORD",
    "PASSWD",
    "PWD",
    "SECRET",
    "TOKEN",
    "API_KEY",
    "APIKEY",
    "ACCESS_KEY",
    "PRIVATE_KEY",
    "AUTH_KEY",
)


def strip_control_chars(text: str) -> str:
    """Remove ANSI escapes and control characters from *text*.

    Line breaks, tabs, and Unicode line/paragraph separators become a single
    space so words are not glued together; other C0/C1 controls and DEL are
    removed.
    """
    if not text:
        return ""
    cleaned = _ANSI_OSC_RE.sub("", text)
    cleaned = _ANSI_CSI_RE.sub("", cleaned)
    cleaned = _ANSI_OTHER_RE.sub("", cleaned)
    pieces: list[str] = []
    for char in cleaned:
        if char in _WHITESPACE_CONTROLS:
            pieces.append(" ")
            continue
        code = ord(char)
        if code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
            continue
        pieces.append(char)
    return "".join(pieces)


def sanitize_text(text: str, max_len: int = 300) -> str:
    """Return single-line *text* with controls stripped, spaces collapsed, capped.

    If *text* is longer than *max_len*, it is truncated and ends with an
    ellipsis, and the result is never longer than *max_len* characters.
    """
    if max_len <= 0 or not text:
        return ""
    collapsed = " ".join(strip_control_chars(text).split())
    if len(collapsed) <= max_len:
        return collapsed
    if max_len == 1:
        return "…"
    return collapsed[: max_len - 1].rstrip() + "…"


def _is_secret_key(key: str) -> bool:
    normalized = key.upper().replace("-", "_")
    return any(part in normalized for part in _SECRET_KEY_PARTS)


def _mask_assignment(match: re.Match[str]) -> str:
    key = match.group("key")
    if not _is_secret_key(key):
        return match.group(0)
    value = match.group("value")
    if len(value) < 2:
        return match.group(0)
    inner = value[1:-1]
    if not inner:
        return match.group(0)
    quote = value[0]
    return f"{match.group('prefix')}{quote}{REDACTED}{quote}"


def _mask_env_assignment(match: re.Match[str]) -> str:
    key = match.group("key")
    if not _is_secret_key(key):
        return match.group(0)
    return f"{match.group('prefix')}{REDACTED}{match.group('tail')}"


def _mask_url_credentials(match: re.Match[str]) -> str:
    return f"{match.group(1)}{REDACTED}@"


def mask_secrets(text: str) -> str:
    """Redact known secret shapes and secret-looking literal assignments.

    Handles AWS access key IDs, GitHub classic and fine-grained tokens,
    Stripe secret/restricted keys, Google API keys, ``sk-`` API keys, Slack
    tokens, PEM private key blocks, URL credentials, and quoted assignments
    (including dict/JSON keys and keyword arguments) whose identifier looks
    like a password, secret, token, or key. Also redacts unquoted uppercase
    ``NAME=value`` environment-style assignments.
    """
    if not text:
        return ""
    masked = _PEM_BLOCK_RE.sub(REDACTED, text)
    masked = _PEM_HEADER_RE.sub(REDACTED, masked)
    masked = _URL_CRED_RE.sub(
        _mask_url_credentials,
        masked,
    )
    for pattern in _TOKEN_PATTERNS:
        masked = pattern.sub(REDACTED, masked)
    for literal in _DEMO_ONLY_VALUES:
        masked = masked.replace(literal, REDACTED)
    masked = _DICT_SECRET_RE.sub(_mask_assignment, masked)
    masked = _ASSIGN_SECRET_RE.sub(_mask_assignment, masked)
    masked = _ENV_SECRET_RE.sub(_mask_env_assignment, masked)
    return masked


def mask_line(line: str, max_len: int = 200) -> str:
    """Return a safe single-line snippet with secrets masked and controls stripped."""
    if not line:
        return ""
    cleaned = strip_control_chars(line)
    masked = mask_secrets(cleaned)
    return sanitize_text(masked, max_len=max_len)


_PATH_SEPARATOR_RE = re.compile(r"([/\\])")


def mask_path(path: str, max_len: int = 300) -> str:
    """Return a sanitized project-relative path with any secrets masked.

    Path segments are masked individually as well as the whole path so
    credentials split by ``/`` or ``\\`` delimiters or embedded in a filename
    are still redacted.
    """
    if not path:
        return ""
    cleaned = strip_control_chars(path)
    masked = mask_secrets(cleaned)
    parts = _PATH_SEPARATOR_RE.split(masked)
    masked = "".join(part if part in ("/", "\\") else mask_secrets(part) for part in parts)
    return sanitize_text(masked, max_len=max_len)


# Keep the callback type explicit for readers of older type checkers.
_MaskCallback = Callable[[re.Match[str]], str]
