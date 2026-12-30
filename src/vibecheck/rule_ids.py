"""Leaf-level canonical rule identifier resolution.

This module deliberately depends on no other VibeCheck modules so foundational
models can canonicalize legacy findings without importing the rule catalogue.
"""

from __future__ import annotations

from typing import Final

KNOWN_RULE_IDS: Final[frozenset[str]] = frozenset(
    {
        "bandit.B301",
        "eslint.no-eval",
        "semgrep.javascript.innerhtml",
        "semgrep.python.django-mark-safe",
        "semgrep.python.eval",
        "semgrep.python.exec",
        "semgrep.python.tls-verify-disabled",
        "vibecheck.auth.insecure-cookie",
        "vibecheck.auth.jwt-verification-disabled",
        "vibecheck.auth.localhost-api-url",
        "vibecheck.auth.mock-bypass",
        "vibecheck.auth.open-cors",
        "vibecheck.auth.unprotected-ai-route",
        "vibecheck.auth.unprotected-mutating-route",
        "vibecheck.baas.missing-rls",
        "vibecheck.baas.open-rules",
        "vibecheck.baas.permissive-write-policy",
        "vibecheck.deploy.chmod-777",
        "vibecheck.deploy.non-root-container",
        "vibecheck.deploy.path-traversal",
        "vibecheck.deploy.secret-in-build-arg",
        "vibecheck.deploy.shell-injection",
        "vibecheck.deploy.sql-injection",
        "vibecheck.deploy.unpinned-base-image",
        "vibecheck.lens.architecture.circular-dependency",
        "vibecheck.lens.architecture.god-module",
        "vibecheck.lens.architecture.orphan-module",
        "vibecheck.lens.boundaries.client-direct-db-import",
        "vibecheck.lens.boundaries.inconsistent-route-auth",
        "vibecheck.lens.boundaries.unbounded-list-query",
        "vibecheck.lens.ops.missing-dockerignore",
        "vibecheck.lens.ops.missing-lockfile",
        "vibecheck.lens.ops.unstructured-server-logging",
        "vibecheck.lens.reliability.missing-error-boundary",
        "vibecheck.lens.reliability.missing-healthcheck",
        "vibecheck.lens.reliability.missing-outbound-timeout",
        "vibecheck.quality.debug-enabled",
        "vibecheck.quality.empty-function",
        "vibecheck.quality.orphan-api-route",
        "vibecheck.quality.placeholder",
        "vibecheck.quality.swallowed-error",
        "vibecheck.quality.undeclared-import",
        "vibecheck.quality.undocumented-env",
        "vibecheck.secrets.client-exposure",
        "vibecheck.secrets.hardcoded",
        "vibecheck.secrets.unignored-env-file",
        "vibecheck.supply-chain.new-package",
        "vibecheck.supply-chain.nonexistent-package",
        "vibecheck.supply-chain.typosquat",
        "vibecheck.verify.added-suppression",
        "vibecheck.verify.moved-secret",
        "vibecheck.verify.swallowed-exception",
        "vibecheck.verify.test-sabotage",
    }
)

_VIBECHECK_ALIAS_ROWS: Final[tuple[tuple[str, str], ...]] = (
    ("B105", "vibecheck.secrets.hardcoded"),
    ("B106", "vibecheck.secrets.hardcoded"),
    ("B107", "vibecheck.secrets.hardcoded"),
    ("B110", "vibecheck.quality.swallowed-error"),
    ("B113", "vibecheck.lens.reliability.missing-outbound-timeout"),
    ("B602", "vibecheck.deploy.shell-injection"),
    ("B603", "vibecheck.deploy.shell-injection"),
    ("B604", "vibecheck.deploy.shell-injection"),
    ("B605", "vibecheck.deploy.shell-injection"),
    ("B607", "vibecheck.deploy.shell-injection"),
    ("B608", "vibecheck.deploy.sql-injection"),
    ("E722", "vibecheck.quality.swallowed-error"),
    ("S105", "vibecheck.secrets.hardcoded"),
    ("S106", "vibecheck.secrets.hardcoded"),
    ("S107", "vibecheck.secrets.hardcoded"),
    ("S110", "vibecheck.quality.swallowed-error"),
    ("S602", "vibecheck.deploy.shell-injection"),
    ("S604", "vibecheck.deploy.shell-injection"),
    ("S605", "vibecheck.deploy.shell-injection"),
    ("S607", "vibecheck.deploy.shell-injection"),
    ("S608", "vibecheck.deploy.sql-injection"),
    ("added-suppression", "vibecheck.verify.added-suppression"),
    ("aws-access-token", "vibecheck.secrets.hardcoded"),
    ("aws-secret-key", "vibecheck.secrets.hardcoded"),
    ("chmod-777", "vibecheck.deploy.chmod-777"),
    ("client-exposure", "vibecheck.secrets.client-exposure"),
    ("client-secret-exposure", "vibecheck.secrets.client-exposure"),
    ("cors-open", "vibecheck.auth.open-cors"),
    ("debug-enabled", "vibecheck.quality.debug-enabled"),
    ("empty-function", "vibecheck.quality.empty-function"),
    ("env-not-documented", "vibecheck.quality.undocumented-env"),
    ("env-not-ignored", "vibecheck.secrets.unignored-env-file"),
    ("generic-api-key", "vibecheck.secrets.hardcoded"),
    ("github-pat", "vibecheck.secrets.hardcoded"),
    ("hardcoded-password", "vibecheck.secrets.hardcoded"),
    ("hardcoded-secret", "vibecheck.secrets.hardcoded"),
    ("insecure-cookie", "vibecheck.auth.insecure-cookie"),
    ("javascript.child-process-exec", "vibecheck.deploy.shell-injection"),
    ("javascript.cors-open", "vibecheck.auth.open-cors"),
    ("jwt-verification-disabled", "vibecheck.auth.jwt-verification-disabled"),
    ("localhost-api-url", "vibecheck.auth.localhost-api-url"),
    ("missing-rls", "vibecheck.baas.missing-rls"),
    ("missing-outbound-timeout", "vibecheck.lens.reliability.missing-outbound-timeout"),
    ("mock-bypass", "vibecheck.auth.mock-bypass"),
    ("moved-secret", "vibecheck.verify.moved-secret"),
    ("new-package", "vibecheck.supply-chain.new-package"),
    ("no-empty", "vibecheck.quality.swallowed-error"),
    ("non-root-container", "vibecheck.deploy.non-root-container"),
    ("nonexistent-package", "vibecheck.supply-chain.nonexistent-package"),
    ("open-rules", "vibecheck.baas.open-rules"),
    ("orphan-api-route", "vibecheck.quality.orphan-api-route"),
    ("path-traversal", "vibecheck.deploy.path-traversal"),
    ("permissive-write-policy", "vibecheck.baas.permissive-write-policy"),
    ("placeholder-marker", "vibecheck.quality.placeholder"),
    ("private-key", "vibecheck.secrets.hardcoded"),
    ("python.debug-true", "vibecheck.quality.debug-enabled"),
    ("python.subprocess-shell-true", "vibecheck.deploy.shell-injection"),
    ("secret-in-build-arg", "vibecheck.deploy.secret-in-build-arg"),
    ("shell-injection", "vibecheck.deploy.shell-injection"),
    ("sql-injection", "vibecheck.deploy.sql-injection"),
    ("stripe-access-token", "vibecheck.secrets.hardcoded"),
    ("swallowed-error", "vibecheck.quality.swallowed-error"),
    ("swallowed-exception", "vibecheck.quality.swallowed-error"),
    ("test-sabotage", "vibecheck.verify.test-sabotage"),
    ("typosquat", "vibecheck.supply-chain.typosquat"),
    ("undeclared-import", "vibecheck.quality.undeclared-import"),
    ("unpinned-base-image", "vibecheck.deploy.unpinned-base-image"),
    ("unprotected-ai-route", "vibecheck.auth.unprotected-ai-route"),
    ("unprotected-mutating-route", "vibecheck.auth.unprotected-mutating-route"),
)
VIBECHECK_ALIASES: Final[dict[str, str]] = dict(_VIBECHECK_ALIAS_ROWS)

TOOL_ALIASES: Final[dict[tuple[str, str], str]] = {
    ("bandit", "B105"): "vibecheck.secrets.hardcoded",
    ("bandit", "B106"): "vibecheck.secrets.hardcoded",
    ("bandit", "B107"): "vibecheck.secrets.hardcoded",
    ("bandit", "B110"): "vibecheck.quality.swallowed-error",
    ("bandit", "B113"): "vibecheck.lens.reliability.missing-outbound-timeout",
    ("bandit", "B301"): "bandit.B301",
    ("bandit", "B602"): "vibecheck.deploy.shell-injection",
    ("bandit", "B603"): "vibecheck.deploy.shell-injection",
    ("bandit", "B604"): "vibecheck.deploy.shell-injection",
    ("bandit", "B605"): "vibecheck.deploy.shell-injection",
    ("bandit", "B607"): "vibecheck.deploy.shell-injection",
    ("bandit", "B608"): "vibecheck.deploy.sql-injection",
    ("eslint", "no-empty"): "vibecheck.quality.swallowed-error",
    ("eslint", "no-eval"): "eslint.no-eval",
    ("ruff", "E722"): "vibecheck.quality.swallowed-error",
    ("ruff", "S105"): "vibecheck.secrets.hardcoded",
    ("ruff", "S106"): "vibecheck.secrets.hardcoded",
    ("ruff", "S107"): "vibecheck.secrets.hardcoded",
    ("ruff", "S110"): "vibecheck.quality.swallowed-error",
    ("ruff", "S602"): "vibecheck.deploy.shell-injection",
    ("ruff", "S604"): "vibecheck.deploy.shell-injection",
    ("ruff", "S605"): "vibecheck.deploy.shell-injection",
    ("ruff", "S607"): "vibecheck.deploy.shell-injection",
    ("ruff", "S608"): "vibecheck.deploy.sql-injection",
    ("semgrep", "javascript.child-process-exec"): "vibecheck.deploy.shell-injection",
    ("semgrep", "javascript.cors-open"): "vibecheck.auth.open-cors",
    ("semgrep", "javascript.innerhtml"): "semgrep.javascript.innerhtml",
    ("semgrep", "python.debug-true"): "vibecheck.quality.debug-enabled",
    ("semgrep", "python.django-mark-safe"): "semgrep.python.django-mark-safe",
    ("semgrep", "python.eval"): "semgrep.python.eval",
    ("semgrep", "python.exec"): "semgrep.python.exec",
    ("semgrep", "python.subprocess-shell-true"): "vibecheck.deploy.shell-injection",
    ("semgrep", "python.tls-verify-disabled"): "semgrep.python.tls-verify-disabled",
}


def canonical_rule_id_for(tool: str, rule: str) -> str | None:
    """Return the curated canonical ID for a known source rule, else None."""
    tool_name = (tool or "").strip().lower()
    rule_name = (rule or "").strip()
    if not rule_name:
        return None
    if tool_name == "gitleaks":
        return "vibecheck.secrets.hardcoded"
    mapped = TOOL_ALIASES.get((tool_name, rule_name))
    if mapped:
        return mapped
    if tool_name == "vibecheck":
        mapped = VIBECHECK_ALIASES.get(rule_name)
        if mapped:
            return mapped
        if rule_name.startswith("vibecheck.") and rule_name in KNOWN_RULE_IDS:
            return rule_name
    if rule_name in KNOWN_RULE_IDS:
        return rule_name
    return None


__all__ = [
    "KNOWN_RULE_IDS",
    "TOOL_ALIASES",
    "VIBECHECK_ALIASES",
    "canonical_rule_id_for",
]
