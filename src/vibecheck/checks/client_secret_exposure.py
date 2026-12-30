"""Detect secrets exposed across client-side environment and component boundaries."""

from __future__ import annotations

import re
from pathlib import Path

from vibecheck.checks.base import CheckContext, fix_prompt_for, make_finding
from vibecheck.graph.extractors.js_lexer import Token as _Token
from vibecheck.graph.extractors.js_lexer import iter_tokens as _iter_js_tokens
from vibecheck.models import (
    Confidence,
    Finding,
    FindingCategory,
    Severity,
)
from vibecheck.redaction import redact_text
from vibecheck.rules import get_rule

_PUBLIC_PREFIXES = (
    "NEXT_PUBLIC_",
    "VITE_",
    "REACT_APP_",
    "EXPO_PUBLIC_",
    "NUXT_PUBLIC_",
    "PUBLIC_",
)
_ENV_NAME = re.compile(
    r"^(?:NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|NUXT_PUBLIC_|PUBLIC_)?"
    r"[A-Z][A-Z0-9_]{2,}$"
)
_STRONG_SECRET_NAME = re.compile(
    r"(?:SECRET|PRIVATE|SERVICE_ROLE|SERVICE_KEY|PASSWORD|PASSWD|"
    r"DATABASE_URL|DB_URL|CREDENTIAL|ACCESS_TOKEN)"
)
_PROVIDER_KEY_NAME = re.compile(
    r"(?:OPENAI|ANTHROPIC|STRIPE|AWS|SUPABASE).*(?:API_KEY|ACCESS_KEY|SECRET)"
)
_CREDENTIAL_LITERAL = re.compile(
    r"(?:"
    r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{12,}"
    r"|\bsk_(?:live|test)_[A-Za-z0-9]{12,}"
    r"|\bAKIA[A-Z0-9]{12,}"
    r"|\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s\"']{6,}"
    r")"
)
_ENV_LINE = re.compile(
    r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$"
)
_USE_CLIENT = re.compile(
    r"""^\s*["']use client["']\s*;?""",
    re.MULTILINE,
)
_JS_SUFFIXES = frozenset({".js", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".mjs", ".cjs", ".vue", ".svelte"})


def _is_client_file(relative: str, text: str) -> bool:
    normalized = "/" + relative.replace("\\", "/")
    if "/pages/api/" in normalized:
        return False
    if _USE_CLIENT.search(text[:4096]):
        return True
    if "/src/components/" in normalized or "/components/" in normalized:
        return True
    return "/pages/" in normalized or "/src/pages/" in normalized


def _is_public_name(name: str) -> bool:
    return name.startswith(_PUBLIC_PREFIXES)


def _is_secret_name(name: str) -> bool:
    upper = name.upper()
    return bool(
        _STRONG_SECRET_NAME.search(upper)
        or _PROVIDER_KEY_NAME.search(upper)
    )


def _contains_credential(value: str) -> bool:
    return bool(_CREDENTIAL_LITERAL.search(value))


def _near_env(tokens: list[_Token], index: int) -> bool:
    start = max(0, index - 14)
    end = min(len(tokens), index + 14)
    return any(
        token.kind == "identifier" and token.value == "env"
        for token in tokens[start:end]
    )


def _env_reference_tokens(tokens: list[_Token]) -> list[_Token]:
    references: list[_Token] = []
    for index, token in enumerate(tokens):
        if token.kind not in {"identifier", "string"}:
            continue
        if not _ENV_NAME.fullmatch(token.value):
            continue
        if _near_env(tokens, index):
            references.append(token)
    return references


def _mask_line(line: str) -> str:
    masked = redact_text(line.strip())
    for match in _CREDENTIAL_LITERAL.finditer(masked):
        value = match.group(0)
        if "*" not in value:
            masked = masked.replace(value, redact_text(value))
    return masked[:400]


def _literal_pattern_hit(line: str) -> bool:
    return bool(_CREDENTIAL_LITERAL.search(line))


class ClientSecretExposureCheck:
    """Find server-only secrets that can be downloaded by a browser."""

    name = "client-secret-exposure"
    version = "2"
    rule_ids = ("vibecheck.secrets.client-exposure",)

    def run(self, target: CheckContext | str | Path) -> list[Finding]:
        context = target
        if not isinstance(context, CheckContext):
            from vibecheck.checks import build_check_context

            context = build_check_context(Path(target))
        findings: list[Finding] = []
        seen: set[tuple[str, int, str]] = set()

        for source in context.files.iter_text(()):
            if source.path.name.startswith(".env"):
                findings.extend(
                    self._scan_env_file(source.relative, source.text, seen)
                )
                continue
            if source.path.suffix.lower() not in _JS_SUFFIXES:
                continue
            client_file = _is_client_file(source.relative, source.text)
            lines = source.text.splitlines()
            tokens = list(_iter_js_tokens(source.text))

            for reference in _env_reference_tokens(tokens):
                name = reference.value
                if not _is_public_name(name) and not (
                    client_file and _is_secret_name(name)
                ):
                    continue
                line_text = (
                    lines[reference.line - 1] if 0 < reference.line <= len(lines) else ""
                )
                if (
                    _is_public_name(name)
                    and not _is_secret_name(name)
                    and not _literal_pattern_hit(line_text)
                ):
                    continue
                key = (source.relative, reference.line, name)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    self._finding(
                        source.relative,
                        reference.line,
                        line_text,
                        name,
                        public=_is_public_name(name),
                    )
                )

            if client_file:
                for token in tokens:
                    if token.kind != "string" or not _contains_credential(token.value):
                        continue
                    key = (source.relative, token.line, "literal")
                    if key in seen:
                        continue
                    line_text = (
                        lines[token.line - 1] if 0 < token.line <= len(lines) else token.value
                    )
                    seen.add(key)
                    findings.append(
                        self._finding(
                            source.relative,
                            token.line,
                            line_text,
                            "server-only credential literal",
                            public=False,
                        )
                    )
        findings.sort(key=lambda finding: (finding.file or "", finding.line or 0, finding.title))
        return findings

    def _scan_env_file(
        self,
        relative: str,
        text: str,
        seen: set[tuple[str, int, str]],
    ) -> list[Finding]:
        findings: list[Finding] = []
        for number, line in enumerate(text.splitlines(), start=1):
            match = _ENV_LINE.match(line)
            if match is None:
                continue
            name, raw_value = match.group(1), match.group(2).strip()
            value = raw_value.strip().strip("\"'")
            if not _is_public_name(name):
                continue
            if not (_is_secret_name(name) or _contains_credential(value)):
                continue
            key = (relative, number, name)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                self._finding(
                    relative,
                    number,
                    line,
                    name,
                    public=True,
                )
            )
        return findings

    def _finding(
        self,
        relative: str,
        line: int,
        snippet: str,
        exposed: str,
        *,
        public: bool,
    ) -> Finding:
        location = f"{relative}:{line}"
        reason = (
            "The public environment-variable prefix tells the build tool to include it "
            "in browser code."
            if public
            else "This server-only secret is referenced directly in a client component."
        )
        return make_finding(
            check=self.name,
            rule="client-exposure",
            canonical_rule_id="vibecheck.secrets.client-exposure",
            title=f"Secret exposed to browser code: {exposed}",
            severity=Severity.FIX_NOW,
            confidence=Confidence.HIGH,
            category=FindingCategory.SECRETS,
            file=relative,
            line=line,
            snippet=_mask_line(snippet),
            symbol=exposed,
            explanation=(
                f"{reason} The value can be downloaded with the page instead of staying on "
                "the server."
            ),
            impact=(
                "Anyone who opens the site can copy the credential and use it against your "
                "account, database, or paid provider."
            ),
            fix_prompt=fix_prompt_for(
                location,
                f"move {exposed} behind a server endpoint and use only a publishable key "
                "that is safe to expose.",
            ),
        )


client_secret_exposure_check = ClientSecretExposureCheck()
CHECKS = (client_secret_exposure_check,)
RULE_METADATA = (get_rule("vibecheck.secrets.client-exposure"),)

__all__ = [
    "CHECKS",
    "RULE_METADATA",
    "ClientSecretExposureCheck",
    "client_secret_exposure_check",
]
