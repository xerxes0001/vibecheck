"""Detect mutating and paid-provider API routes that have no auth guard."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from vibecheck.checks.base import CheckContext, fix_prompt_for, make_finding
from vibecheck.graph.extractors.api import RouteDef, extract_routes
from vibecheck.graph.extractors.services import ServiceCall, extract_service_calls
from vibecheck.models import (
    Confidence,
    Finding,
    FindingCategory,
    Severity,
)
from vibecheck.rules import get_rule

_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_PAID_SERVICES = frozenset(
    {"openai", "anthropic", "gemini", "replicate", "stripe"}
)


def _python_route_description(methods: set[str], route_path: str | None) -> str:
    method_text = ",".join(sorted(methods)) or "ANY"
    return f"{method_text} {route_path or '/unknown'}"


class UnprotectedRoutesCheck:
    """Find paid or mutating endpoints without a recognizable guard."""

    name = "unprotected-routes"
    version = "2"
    rule_ids = (
        "vibecheck.auth.unprotected-ai-route",
        "vibecheck.auth.unprotected-mutating-route",
    )

    def run(self, target: CheckContext | str | Path) -> list[Finding]:
        context = target
        if not isinstance(context, CheckContext):
            from vibecheck.checks import build_check_context

            context = build_check_context(Path(target))
        findings: list[Finding] = []
        service_calls = extract_service_calls(context.files)
        for route in extract_routes(context.files):
            if route.guards:
                continue
            paid = self._route_is_paid(route, service_calls)
            mutating = tuple(
                method for method in route.methods if method in _MUTATING_METHODS
            )
            if not paid and not mutating:
                continue
            description = _python_route_description(set(route.methods), route.path)
            if route.framework in {"fastapi", "flask", "django", "next-pages"}:
                findings.append(
                    self._finding(route.file, route.line, description, paid=paid)
                )
                continue
            for method in mutating if not paid else route.methods:
                findings.append(
                    self._finding(
                        route.file,
                        route.line,
                        f"{method} {route.path}",
                        paid=paid,
                    )
                )
        findings.sort(
            key=lambda finding: (
                finding.file or "",
                finding.line or 0,
                finding.canonical_rule_id,
            )
        )
        return findings

    def _route_is_paid(
        self,
        route: RouteDef,
        service_calls: Sequence[ServiceCall],
    ) -> bool:
        for call in service_calls:
            if call.file != route.file or call.service not in _PAID_SERVICES:
                continue
            if route.framework in {"next-app", "next-pages"}:
                return True
            if (
                route.handler_symbol
                and call.symbol
                and call.symbol == route.handler_symbol
            ):
                return True
            if route.handler_symbol and call.symbol:
                if (
                    call.line >= route.line
                    and route.end_line
                    and call.line <= route.end_line
                ):
                    return True
                continue
            if call.line < route.line:
                continue
            if route.end_line and call.line <= route.end_line:
                return True
        return False

    def _finding(
        self,
        relative: str,
        line: int,
        route: str,
        *,
        paid: bool,
    ) -> Finding:
        location = f"{relative}:{line}"
        if paid:
            return make_finding(
                check=self.name,
                rule="unprotected-ai-route",
                canonical_rule_id="vibecheck.auth.unprotected-ai-route",
                title=f"Paid AI or payment route has no auth guard: {route}",
                severity=Severity.FIX_NOW,
                confidence=Confidence.HIGH,
                category=FindingCategory.AUTH,
                file=relative,
                line=line,
                snippet=f"{route} calls a paid provider without authentication",
                symbol=route,
                explanation=(
                    f"The route {route} can call OpenAI, Anthropic, Replicate, Google AI, or "
                    "Stripe, but this handler has no recognizable authentication or rate limit."
                ),
                impact=(
                    "Anyone who finds the URL can call it repeatedly and spend your API quota "
                    "or create payment operations."
                ),
                fix_prompt=fix_prompt_for(
                    location,
                    "require a signed-in user and apply a rate limit before the handler calls "
                    "the paid provider.",
                ),
            )
        return make_finding(
            check=self.name,
            rule="unprotected-mutating-route",
            canonical_rule_id="vibecheck.auth.unprotected-mutating-route",
            title=f"Mutating route has no auth guard: {route}",
            severity=Severity.FIX_SOON,
            confidence=Confidence.MEDIUM,
            category=FindingCategory.AUTH,
            file=relative,
            line=line,
            snippet=f"{route} changes data without a recognized auth guard",
            symbol=route,
            explanation=(
                f"The route {route} creates, updates, or deletes data, but the handler has no "
                "recognizable sign-in, ownership, or rate-limit guard."
            ),
            impact=(
                "Any visitor can change or delete records that should belong to a signed-in "
                "user."
            ),
            fix_prompt=fix_prompt_for(
                location,
                "require authentication and verify that the signed-in user owns the record "
                "before changing it.",
            ),
        )


unprotected_routes_check = UnprotectedRoutesCheck()
CHECKS = (unprotected_routes_check,)
RULE_METADATA = (
    get_rule("vibecheck.auth.unprotected-ai-route"),
    get_rule("vibecheck.auth.unprotected-mutating-route"),
)

__all__ = [
    "CHECKS",
    "RULE_METADATA",
    "UnprotectedRoutesCheck",
    "unprotected_routes_check",
]
