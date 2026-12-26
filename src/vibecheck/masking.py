"""Secret masking.

Secrets are shown only as a short recognisable fragment so a person can tell
which key was found without the report ever containing a usable value.
"""

from __future__ import annotations

import re

# Below this length there is no safe fragment to show: a 10 character secret
# with 4 characters at each end would be more than half revealed.
_MIN_MASKABLE = 16
_HEAD = 4
_TAIL = 4


def mask_secret(value: str) -> str:
    """Return a display-safe form of *value*.

    Short values are hidden completely. Longer ones keep a few characters at
    each end, which is enough to identify the key and not enough to use it.
    """
    text = (value or "").strip()
    if not text:
        return ""
    if len(text) < _MIN_MASKABLE:
        return "*" * len(text)
    return f"{text[:_HEAD]}{'*' * (len(text) - _HEAD - _TAIL)}{text[-_TAIL:]}"


_QUOTED = re.compile(r"'([^'\n]{4,})'|\"([^\"\n]{4,})\"")


def mask_quoted_secrets(text: str) -> str:
    """Mask any quoted literal inside *text*.

    Scanners such as Bandit put the offending value straight into their
    message, so a message about a hardcoded password arrives with the password
    in it. Quoted literals in those messages are the value itself.
    """
    if not text:
        return text

    def replace(match: re.Match[str]) -> str:
        value = match.group(1) or match.group(2) or ""
        quote = match.group(0)[0]
        return f"{quote}{mask_secret(value)}{quote}"

    return _QUOTED.sub(replace, text)
