"""Text masking and finding redaction."""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Iterable

from vibecheck.models import Finding
from vibecheck.redaction.patterns import (
    _ALREADY_MASKED_8,
    _ALREADY_MASKED_12,
    _BEARER,
    _CREDENTIAL_URL,
    _MAX_INPUT_CHARS,
    _PEM_BLOCK,
    _PROVIDER_PATTERNS,
    _QUERY_SECRET,
    _QUOTED_ASSIGNMENT,
    _SAFE_VALUE_PREFIXES,
    _SENTINEL_8,
    _SENTINEL_12,
    _UNQUOTED_ASSIGNMENT,
    MASK_STARS,
    REDACTED,
)


def _is_already_masked(text: str) -> bool:
    if text == _SENTINEL_8 or text == _SENTINEL_12:
        return True
    if _ALREADY_MASKED_8.fullmatch(text):
        return True
    return _ALREADY_MASKED_12.fullmatch(text) is not None


def mask_secret(value: str) -> str:
    """Return a fixed-width display mask for *value*.

    Empty input stays empty. 1-4 characters become ``********``, 5-11 keep two
    characters at each end, and 12 or more keep four at each end. The mask is
    idempotent and never reveals the original length.
    """
    text = (value or "").strip()
    if not text:
        return ""
    if _is_already_masked(text):
        return text
    if len(text) <= 4:
        return _SENTINEL_8
    if len(text) <= 11:
        return f"{text[:2]}{_SENTINEL_8}{text[-2:]}"
    return f"{text[:4]}{MASK_STARS}{text[-4:]}"


def _mask_token(match: re.Match[str]) -> str:
    return mask_secret(match.group(0))


def _mask_bearer(match: re.Match[str]) -> str:
    return f"{match.group('scheme')}{mask_secret(match.group('token'))}"


def _mask_credential_url(match: re.Match[str]) -> str:
    return f"{match.group('prefix')}{mask_secret(match.group('password'))}{match.group('suffix')}"


def _mask_query(match: re.Match[str]) -> str:
    return f"{match.group('prefix')}{mask_secret(match.group('value'))}"


def _mask_quoted_assignment(match: re.Match[str]) -> str:
    value = match.group("value")
    return (
        f"{match.group('lead')}{match.group('key')}{match.group('closekey')}"
        f"{match.group('sep')}{match.group('quote')}{mask_secret(value)}{match.group('quote')}"
    )


def _mask_unquoted_assignment(match: re.Match[str]) -> str:
    value = match.group("value")
    lowered = value.lower()
    if lowered.startswith(_SAFE_VALUE_PREFIXES):
        return match.group(0)
    if _is_already_masked(value):
        return match.group(0)
    return f"{match.group('key')}{match.group('sep')}{mask_secret(value)}"


def redact_text(text: str) -> str:
    """Mask every recognised credential form inside *text*."""
    if not text:
        return text
    if len(text) > _MAX_INPUT_CHARS:
        text = text[:_MAX_INPUT_CHARS]
    redacted = _PEM_BLOCK.sub(REDACTED, text)
    for pattern in _PROVIDER_PATTERNS:
        redacted = pattern.sub(_mask_token, redacted)
    redacted = _BEARER.sub(_mask_bearer, redacted)
    redacted = _CREDENTIAL_URL.sub(_mask_credential_url, redacted)
    redacted = _QUERY_SECRET.sub(_mask_query, redacted)
    redacted = _QUOTED_ASSIGNMENT.sub(_mask_quoted_assignment, redacted)
    redacted = _UNQUOTED_ASSIGNMENT.sub(_mask_unquoted_assignment, redacted)
    return redacted


def redact_finding(finding: Finding) -> Finding:
    """Return a copy of *finding* with every text field redacted.

    When an identity input (canonical rule, path, symbol, or snippet) changes,
    the fingerprint and id are recomputed from the redacted values so a raw
    secret can never become a dictionary oracle through a published hash.
    """
    file = redact_text(finding.file) if finding.file else finding.file
    symbol = redact_text(finding.symbol) if finding.symbol else finding.symbol
    canonical = redact_text(finding.canonical_rule_id)
    rule = redact_text(finding.rule)
    tool = redact_text(finding.tool)
    title = redact_text(finding.title)
    snippet = redact_text(finding.snippet)
    explanation = redact_text(finding.plain_explanation)
    impact = redact_text(finding.what_could_happen)
    fix_prompt = redact_text(finding.fix_prompt)
    identity_changed = (
        file != finding.file
        or symbol != finding.symbol
        or snippet != finding.snippet
        or canonical != finding.canonical_rule_id
    )
    return dataclasses.replace(
        finding,
        id="" if identity_changed else finding.id,
        fingerprint="" if identity_changed else finding.fingerprint,
        tool=tool,
        rule=rule,
        canonical_rule_id=canonical,
        title=title,
        file=file,
        snippet=snippet,
        symbol=symbol,
        plain_explanation=explanation,
        what_could_happen=impact,
        fix_prompt=fix_prompt,
    )


def redact_findings(findings: Iterable[Finding]) -> list[Finding]:
    return [redact_finding(finding) for finding in findings]
