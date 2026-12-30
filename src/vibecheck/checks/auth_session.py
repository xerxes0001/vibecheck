"""Auth bypasses, unsafe session cookies, JWT footguns, and localhost URLs."""

from __future__ import annotations

import ast
from collections.abc import Sequence
from pathlib import Path

from vibecheck.checks._auth_js import scan_javascript, scan_json
from vibecheck.checks._auth_python import (
    _JS_SUFFIXES,
    _is_python_cookie_call,
    _masked_source_line,
    _python_admin_fallback,
    _python_cookie_reasons,
    _python_jwt_call,
    _python_jwt_dict,
    _python_mock_comparison,
)
from vibecheck.checks.base import CheckContext, fix_prompt_for, make_finding
from vibecheck.filesystem import SourceFile
from vibecheck.graph.extractors.python import parse_python
from vibecheck.models import (
    Confidence,
    Finding,
    FindingCategory,
    Severity,
)
from vibecheck.redaction import redact_text
from vibecheck.rules import get_rule


class AuthSessionCheck:
    """Find auth bypasses, weak session settings, and localhost API calls."""

    name = "auth-and-session-traps"
    version = "2"
    rule_ids = (
        "vibecheck.auth.mock-bypass",
        "vibecheck.auth.jwt-verification-disabled",
        "vibecheck.auth.insecure-cookie",
        "vibecheck.auth.localhost-api-url",
    )

    def run(self, target: CheckContext | str | Path) -> list[Finding]:
        context = target
        if not isinstance(context, CheckContext):
            from vibecheck.checks import build_check_context

            context = build_check_context(Path(target))
        findings: list[Finding] = []
        for source in context.files.iter_text(()):
            suffix = source.path.suffix.lower()
            if suffix == ".py":
                findings.extend(self._scan_python(source))
            elif suffix in _JS_SUFFIXES:
                findings.extend(
                    self._scan_javascript(
                        source.relative, source.text, source.path.as_posix()
                    )
                )
            elif suffix == ".json":
                findings.extend(self._scan_json(source.relative, source.text))
        findings.sort(
            key=lambda finding: (
                finding.file or "",
                finding.line or 0,
                finding.canonical_rule_id,
            )
        )
        return findings

    def _scan_python(self, source: SourceFile) -> list[Finding]:
        relative = source.relative
        text = source.text
        tree = parse_python(source)
        if tree is None:
            return []
        lines = text.splitlines()
        findings: list[Finding] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Compare):
                literal = _python_mock_comparison(node)
                if literal is not None:
                    findings.append(
                        self._mock_bypass(
                            relative,
                            node.lineno,
                            _masked_source_line(lines, node.lineno, (literal,)),
                            f"{relative}:{node.lineno}",
                        )
                    )
            elif isinstance(node, ast.Assign) and _python_admin_fallback(node):
                findings.append(
                    self._mock_bypass(
                        relative,
                        node.lineno,
                        redact_text(lines[node.lineno - 1].strip()),
                        f"{relative}:{node.lineno}",
                    )
                )
            elif isinstance(node, ast.Dict) and _python_jwt_dict(node):
                findings.append(
                    self._jwt_disabled(
                        relative,
                        node.lineno,
                        redact_text(lines[node.lineno - 1].strip()),
                    )
                )
            elif isinstance(node, ast.Call):
                if _python_jwt_call(node):
                    findings.append(
                        self._jwt_disabled(
                            relative,
                            node.lineno,
                            redact_text(lines[node.lineno - 1].strip()),
                        )
                    )
                if _is_python_cookie_call(node):
                    reasons, cookie_name = _python_cookie_reasons(node)
                    if reasons:
                        findings.append(
                            self._insecure_cookie(
                                relative,
                                node.lineno,
                                redact_text(lines[node.lineno - 1].strip()),
                                cookie_name,
                                reasons,
                            )
                        )
        return _deduplicate(findings)

    def _scan_javascript(self, relative: str, text: str, path_hint: str = "") -> list[Finding]:
        return _deduplicate(scan_javascript(self, relative, text, path_hint))

    def _scan_json(self, relative: str, text: str) -> list[Finding]:
        return _deduplicate(scan_json(self, relative, text))

    def _mock_bypass(
        self, relative: str, line: int, snippet: str, symbol: str
    ) -> Finding:
        return make_finding(
            check=self.name,
            rule="mock-bypass",
            canonical_rule_id="vibecheck.auth.mock-bypass",
            title="Mock authentication or admin bypass is active",
            severity=Severity.FIX_NOW,
            confidence=Confidence.HIGH,
            category=FindingCategory.AUTH,
            file=relative,
            line=line,
            snippet=snippet,
            symbol=symbol,
            explanation=(
                "The code accepts a hardcoded token value or returns an admin user without "
                "checking a real credential."
            ),
            impact=(
                "Anyone who knows the mock value, or reaches the fallback path, can sign in "
                "as an administrator."
            ),
            fix_prompt=fix_prompt_for(
                f"{relative}:{line}",
                "remove the mock comparison and admin fallback, then verify a real signed "
                "session before granting access.",
            ),
        )

    def _jwt_disabled(self, relative: str, line: int, snippet: str) -> Finding:
        return make_finding(
            check=self.name,
            rule="jwt-verification-disabled",
            canonical_rule_id="vibecheck.auth.jwt-verification-disabled",
            title="JWT signature verification is disabled",
            severity=Severity.FIX_NOW,
            confidence=Confidence.HIGH,
            category=FindingCategory.AUTH,
            file=relative,
            line=line,
            snippet=snippet,
            symbol=f"{relative}:{line}:jwt",
            explanation=(
                "The token decoder is configured to skip signature verification or accept "
                "the unsigned 'none' algorithm."
            ),
            impact=(
                "Anyone can edit the user ID and role inside a token and still be accepted "
                "as signed in."
            ),
            fix_prompt=fix_prompt_for(
                f"{relative}:{line}",
                "verify the signature with the expected algorithm and key, and reject "
                "unsigned tokens.",
            ),
        )

    def _insecure_cookie(
        self,
        relative: str,
        line: int,
        snippet: str,
        cookie_name: str | None,
        reasons: Sequence[str],
        *,
        identity: str | None = None,
    ) -> Finding:
        detail = "; ".join(reasons)
        return make_finding(
            check=self.name,
            rule="insecure-cookie",
            canonical_rule_id="vibecheck.auth.insecure-cookie",
            title="Session cookie has insecure settings",
            severity=Severity.FIX_SOON,
            confidence=Confidence.HIGH,
            category=FindingCategory.AUTH,
            file=relative,
            line=line,
            snippet=snippet,
            symbol=identity
            or f"cookie:{cookie_name or f'line-{line}'}",
            explanation=f"This cookie sets {detail}.",
            impact=(
                "JavaScript on the page or someone watching plain HTTP traffic can steal "
                "the session cookie and act as the user."
            ),
            fix_prompt=fix_prompt_for(
                f"{relative}:{line}",
                "set httpOnly and secure to true, and avoid SameSite=None unless the cookie "
                "also requires and enables HTTPS.",
            ),
        )

    def _localhost(self, relative: str, line: int, url: str) -> Finding:
        return make_finding(
            check=self.name,
            rule="localhost-api-url",
            canonical_rule_id="vibecheck.auth.localhost-api-url",
            title="Frontend API URL points at localhost",
            severity=Severity.FIX_SOON,
            confidence=Confidence.MEDIUM,
            category=FindingCategory.AUTH,
            file=relative,
            line=line,
            snippet=redact_text(f"localhost URL {url}"),
            symbol=f"localhost:{line}:{url}",
            explanation=(
                "Browser code is configured to call a loopback address that only exists on "
                "a developer's computer."
            ),
            impact=(
                "The deployed site tries to contact the visitor's own computer, so every API "
                "request fails."
            ),
            fix_prompt=fix_prompt_for(
                f"{relative}:{line}",
                "read the API base URL from an environment variable and set it to the "
                "deployed server address.",
            ),
        )


def _deduplicate(findings: Sequence[Finding]) -> list[Finding]:
    seen: set[tuple[str | None, int | None, str, str]] = set()
    result: list[Finding] = []
    for finding in findings:
        key = (
            finding.file,
            finding.line,
            finding.canonical_rule_id,
            finding.symbol or "",
        )
        if key in seen:
            continue
        seen.add(key)
        result.append(finding)
    return result


auth_session_check = AuthSessionCheck()
CHECKS = (auth_session_check,)
RULE_METADATA = (
    get_rule("vibecheck.auth.mock-bypass"),
    get_rule("vibecheck.auth.jwt-verification-disabled"),
    get_rule("vibecheck.auth.insecure-cookie"),
    get_rule("vibecheck.auth.localhost-api-url"),
)

__all__ = [
    "CHECKS",
    "RULE_METADATA",
    "AuthSessionCheck",
    "auth_session_check",
]
