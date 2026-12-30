"""Redaction patterns and sensitivity markers."""

from __future__ import annotations

import re
from typing import Final

REDACTED: Final[str] = "[REDACTED]"
MASK_STARS: Final[str] = "************"

_SENTINEL_8 = "********"
_SENTINEL_12 = MASK_STARS
_MAX_INPUT_CHARS = 65_536
_MAX_VALUE_CHARS = 4096

_SENSITIVE_KEY_WORDS = (
    "secret",
    "token",
    "password",
    "passwd",
    "pwd",
    "api[_-]?key",
    "apikey",
    "private[_-]?key",
    "access[_-]?key",
    "client[_-]?secret",
    "credential[s]?",
    "auth[_-]?token",
    "authkey",
    "session[_-]?id",
    "sessionid",
)

SENSITIVE_KEY_TOKENS: Final[frozenset[str]] = frozenset(
    {
        "secret",
        "secrets",
        "token",
        "tokens",
        "password",
        "passwords",
        "passwd",
        "pwd",
        "apikey",
        "accesskey",
        "privatekey",
        "secretkey",
        "signingkey",
        "encryptionkey",
        "credential",
        "credentials",
        "authorization",
        "auth",
        "bearer",
        "cookie",
        "clientsecret",
        "apisecret",
        "authtoken",
        "accesstoken",
        "refreshtoken",
        "sessionid",
    }
)

_SENSITIVE_JOINED = (
    "apikey",
    "secretkey",
    "privatekey",
    "accesskey",
    "clientsecret",
    "accesstoken",
    "refreshtoken",
    "authtoken",
    "signingkey",
    "encryptionkey",
    "credential",
    "authkey",
    "sessionid",
)

# Aggregate metadata fields mention secrets/tokens without containing a value.
SAFE_KEY_NAMES: Final[frozenset[str]] = frozenset(
    {
        "authstatus",
        "criticalsecretcount",
        "guardedbyauth",
        "movedsecretcount",
        "secretcount",
        "tokencount",
        "tokenestimate",
        "totaltokenestimate",
    }
)

_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_KEY_SEPARATORS = re.compile(r"[^a-z0-9]+")

_ALREADY_MASKED_8 = re.compile(r".{2}\*{8}.{2}")
_ALREADY_MASKED_12 = re.compile(r".{4}\*{12}.{4}")

_PEM_BLOCK = re.compile(
    r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----"
    r"[\s\S]{0,8192}?"
    r"-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----"
)

# Provider-prefixed credentials. Quantifiers are bounded so matching stays
# linear on adversarial input. Non-alphanumeric boundaries let a secret be
# masked inside underscore-delimited filenames and path components.
_PROVIDER_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?<![A-Za-z0-9])(?:AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA)"
        r"[A-Z0-9]{12,20}(?![A-Za-z0-9])"
    ),
    re.compile(
        r"(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{16,512}(?![A-Za-z0-9])"
    ),
    re.compile(
        r"(?<![A-Za-z0-9])sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,512}"
        r"(?![A-Za-z0-9])"
    ),
    re.compile(
        r"(?<![A-Za-z0-9])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{12,512}"
        r"(?![A-Za-z0-9])"
    ),
    re.compile(
        r"(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{16,512}(?![A-Za-z0-9])"
    ),
    re.compile(
        r"(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{16,512}(?![A-Za-z0-9])"
    ),
    re.compile(
        r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{16,512}(?![A-Za-z0-9])"
    ),
    re.compile(
        r"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,512}(?![A-Za-z0-9])"
    ),
    re.compile(
        r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{8,512}\."
        r"[A-Za-z0-9_-]{8,512}\.[A-Za-z0-9_-]{8,512}(?![A-Za-z0-9])"
    ),
)

_BEARER = re.compile(
    r"(?P<scheme>\b(?:Bearer|Basic)\s+)(?P<token>[A-Za-z0-9._~+/=-]{8,512})",
    re.IGNORECASE,
)

_CREDENTIAL_URL = re.compile(
    r"(?P<prefix>\b[A-Za-z][A-Za-z0-9+.-]{0,20}://[^\s:/@]{1,128}:)"
    r"(?P<password>[^\s@]{1,512})"
    r"(?P<suffix>@)"
)

_QUERY_SECRET = re.compile(
    r"(?P<prefix>[?&](?:token|key|api[_-]?key|apikey|secret|password|passwd|pwd|"
    r"auth|authorization|access[_-]?token|refresh[_-]?token|client[_-]?secret|"
    r"session|sessionid|sig|signature)=)"
    r"(?P<value>[^&#\s]{3,512})",
    re.IGNORECASE,
)

_SECRET_KEY_WORDS = "|".join(_SENSITIVE_KEY_WORDS)

_QUOTED_ASSIGNMENT = re.compile(
    rf"""(?ix)
    (?P<lead>(?<![A-Za-z0-9_])["']?)
    (?P<key>[A-Za-z0-9_.-]*(?:{_SECRET_KEY_WORDS})[A-Za-z0-9_.-]*)
    (?P<closekey>["']?)
    (?P<sep>\s*[:=]\s*)
    (?P<quote>["'`])
    (?P<value>[^"'`\n]{{4,512}})
    (?P=quote)
    """
)

_UNQUOTED_ASSIGNMENT = re.compile(
    rf"""(?ix)
    (?P<key>(?<![A-Za-z0-9_])[A-Za-z0-9_.-]*(?:{_SECRET_KEY_WORDS})[A-Za-z0-9_.-]*)
    (?P<sep>\s*[:=]\s*)
    (?P<value>[A-Za-z0-9_./+=-]{{8,512}})
    """
)

_SAFE_VALUE_PREFIXES = (
    "os.",
    "os[",
    "process.",
    "env.",
    "settings.",
    "config.",
    "import.",
    "getenv",
    "system.",
    "environment.",
    "$",
    "{",
    "<",
)
