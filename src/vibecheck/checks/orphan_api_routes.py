"""Check 6: the frontend calls an API route the backend never defines."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from vibecheck.checks.base import fix_prompt_for, iter_files, make_finding, parse_python
from vibecheck.models import Confidence, Finding, Severity

# fetch("/api/thing") / axios.get('/api/thing') / $.get("/api/thing")
_FRONTEND_CALL = re.compile(
    r"""(?:fetch|axios\.(?:get|post|put|patch|delete)|\$\.(?:get|post|ajax))\s*\(\s*[`"']([^`"']+)[`"']""",
    re.IGNORECASE,
)
# /api/... or /v1/... prefixes only: a relative page link is not an API route.
_API_PATH = re.compile(r"^/[a-z0-9_-]+/[a-z0-9_./:-]*", re.IGNORECASE)


def _normalise(path: str) -> str:
    """Drop the query string, template parts and any trailing slash."""
    cleaned = path.split("?", 1)[0].split("#", 1)[0]
    cleaned = re.sub(r"\$\{[^}]*\}", ":param", cleaned)
    cleaned = re.sub(r"\{[^}]*\}", ":param", cleaned)
    return cleaned.rstrip("/") or "/"


def _backend_routes(root: Path) -> set[str]:
    """Every route the Python or Express backend defines."""
    routes: set[str] = set()

    for source in iter_files(root, (".py",)):
        tree = parse_python(source)
        if tree is None:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for decorator in node.decorator_list:
                if not isinstance(decorator, ast.Call):
                    continue
                for argument in decorator.args:
                    if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
                        if argument.value.startswith("/"):
                            routes.add(_normalise(argument.value))

    express = re.compile(
        r"""\bapp\.(?:get|post|put|patch|delete|all|use)\s*\(\s*[`"']([^`"']+)[`"']""",
        re.IGNORECASE,
    )
    for source in iter_files(root, (".js", ".jsx", ".ts", ".tsx")):
        for match in express.finditer(source.text):
            routes.add(_normalise(match.group(1)))

    return routes


class OrphanApiRoutesCheck:
    """Report frontend calls with no matching backend route."""

    name = "orphan-api-routes"

    def run(self, root: str | Path) -> list[Finding]:
        root_path = Path(root)
        routes = _backend_routes(root_path)
        if not routes:
            # No backend in this project, so there is nothing to compare against.
            return []

        findings: list[Finding] = []
        seen: set[tuple[str, str]] = set()

        for source in iter_files(root_path, (".js", ".jsx", ".ts", ".tsx")):
            for number, line in enumerate(source.text.splitlines(), start=1):
                for match in _FRONTEND_CALL.finditer(line):
                    raw = match.group(1)
                    if not _API_PATH.match(raw) or raw.startswith(("http://", "https://")):
                        continue
                    path = _normalise(raw)
                    if path in routes:
                        continue
                    # A route registered with a parameter still matches.
                    if any(route.startswith(path.split(":param")[0]) and ":param" in route for route in routes):
                        continue
                    key = (source.relative, path)
                    if key in seen:
                        continue
                    seen.add(key)
                    location = f"{source.relative}:{number}"
                    findings.append(
                        make_finding(
                            check=self.name,
                            rule="orphan-api-route",
                            title=f"Possible missing backend route: {path}",
                            severity=Severity.HIGH,
                            confidence=Confidence.MEDIUM,
                            file=source.relative,
                            line=number,
                            snippet=raw[:120],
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
