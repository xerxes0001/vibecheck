"""Check 6: the frontend calls an API route the backend never defines."""

from __future__ import annotations

import re
from pathlib import Path

from vibecheck.checks.base import (
    CheckContext,
    coerce_context,
    fix_prompt_for,
    make_finding,
)
from vibecheck.filesystem import FileIndex
from vibecheck.graph.extractors.api import (
    extract_api_calls,
    extract_routes,
    normalize_route_path,
)
from vibecheck.models import Confidence, Finding, Severity
from vibecheck.redaction import redact_text
from vibecheck.rules import get_rule

_API_PATH = re.compile(r"^/[a-z0-9_-]+/[a-z0-9_./:{}_-]*", re.IGNORECASE)


def _normalise(path: str) -> str:
    """Normalize a route path for compatibility with the old check helper."""
    return normalize_route_path(path)


def _backend_routes(files: FileIndex) -> set[str]:
    """Every normalized route the Python or JavaScript backend defines."""
    return {route.path for route in extract_routes(files)}


def _match_key(path: str) -> str:
    return re.sub(r"\{[^}]+\}", "{}", normalize_route_path(path))


class OrphanApiRoutesCheck:
    """Report frontend calls with no matching backend route."""

    name = "orphan-api-routes"
    version = "2"
    rule_ids = ("vibecheck.quality.orphan-api-route",)

    def run(self, target: CheckContext | str | Path) -> list[Finding]:
        context = coerce_context(target)
        routes = _backend_routes(context.files)
        if not routes:
            # No backend in this project, so there is nothing to compare against.
            return []

        route_keys = {_match_key(route) for route in routes}
        findings: list[Finding] = []
        seen: set[tuple[str, str]] = set()

        for call in extract_api_calls(context.files):
            raw = call.raw_path
            if not _API_PATH.match(raw) or raw.startswith(("http://", "https://")):
                continue
            path = call.path
            if _match_key(path) in route_keys:
                continue
            key = (call.file, path)
            if key in seen:
                continue
            seen.add(key)
            location = f"{call.file}:{call.line}"
            findings.append(
                make_finding(
                    check=self.name,
                    rule="orphan-api-route",
                    canonical_rule_id="vibecheck.quality.orphan-api-route",
                    title=f"Possible missing backend route: {path}",
                    severity=Severity.FIX_SOON,
                    confidence=Confidence.MEDIUM,
                    file=call.file,
                    line=call.line,
                    snippet=redact_text(raw[:120]),
                    symbol=path,
                    explanation=(
                        f"This code calls {path}, but no backend route in the project "
                        "matches it. The finding says Possible because the route may be "
                        "defined somewhere this check cannot see."
                    ),
                    impact=(
                        "The request comes back 404, so the button or screen that calls "
                        "it silently does nothing."
                    ),
                    fix_prompt=fix_prompt_for(
                        location,
                        f"add the missing backend route for {path}, or correct the "
                        "path in the call so it matches a route that exists.",
                    ),
                )
            )
        return findings


orphan_api_routes_check = OrphanApiRoutesCheck()
CHECKS = (orphan_api_routes_check,)
RULE_METADATA = (get_rule("vibecheck.quality.orphan-api-route"),)

__all__ = [
    "CHECKS",
    "RULE_METADATA",
    "OrphanApiRoutesCheck",
    "orphan_api_routes_check",
]
