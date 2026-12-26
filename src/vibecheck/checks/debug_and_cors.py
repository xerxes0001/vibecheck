"""Check 9: debug mode left on, or CORS open to every origin."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from vibecheck.checks.base import fix_prompt_for, iter_files, make_finding, parse_python
from vibecheck.models import Confidence, Finding, Severity

_CORS_OPEN = re.compile(
    r"""cors\s*\(\s*\)|cors\s*\(\s*\{\s*(?:origin\s*:\s*["'*]["']|origin\s*:\s*true)""",
    re.IGNORECASE,
)
_DEBUG_JS = re.compile(r"""\bdebug\s*:\s*true\b""", re.IGNORECASE)


class DebugAndCorsCheck:
    """Report a debug switch left on, or a CORS policy that trusts everyone."""

    name = "debug-and-cors"

    def run(self, root: str | Path) -> list[Finding]:
        findings: list[Finding] = []

        for source in iter_files(root, (".py",)):
            tree = parse_python(source)
            if tree is None:
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Assign):
                    targets = [target.id for target in node.targets if isinstance(target, ast.Name)]
                    if (
                        any(name.upper() == "DEBUG" for name in targets)
                        and isinstance(node.value, ast.Constant)
                        and node.value.value is True
                    ):
                        findings.append(
                            self._debug(source.relative, node.lineno, "DEBUG is set to True")
                        )
                if isinstance(node, ast.Call):
                    for keyword in node.keywords:
                        if (
                            keyword.arg == "debug"
                            and isinstance(keyword.value, ast.Constant)
                            and keyword.value.value is True
                        ):
                            findings.append(
                                self._debug(
                                    source.relative,
                                    getattr(node, "lineno", None),
                                    "the app is started with debug=True",
                                )
                            )

        for source in iter_files(root, (".js", ".jsx", ".ts", ".tsx")):
            for number, line in enumerate(source.text.splitlines(), start=1):
                if _CORS_OPEN.search(line):
                    location = f"{source.relative}:{number}"
                    findings.append(
                        make_finding(
                            check=self.name,
                            rule="cors-open",
                            title="CORS is open to every origin",
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            file=source.relative,
                            line=number,
                            snippet=line.strip()[:120],
                            explanation=(
                                "cors() with no options, or with origin '*', lets any website "
                                "call this API."
                            ),
                            impact=(
                                "Another site can call your API using a signed-in visitor's "
                                "session and read the answer, so it can act as your users."
                            ),
                            fix_prompt=fix_prompt_for(
                                location,
                                "list the origins that are actually allowed instead of "
                                "allowing every origin.",
                            ),
                        )
                    )
                if _DEBUG_JS.search(line):
                    findings.append(
                        self._debug(source.relative, number, "debug is switched on")
                    )
        return findings

    def _debug(self, relative: str, line: int | None, what: str) -> Finding:
        location = f"{relative}:{line}" if line else relative
        return make_finding(
            check=self.name,
            rule="debug-enabled",
            title="Debug mode is switched on",
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            file=relative,
            line=line,
            explanation=f"{what.capitalize()}, so the app shows internal detail to whoever uses it.",
            impact=(
                "Visitors see file paths, settings and error pages, and on some setups the "
                "debug console lets them run code on the server."
            ),
            fix_prompt=fix_prompt_for(
                location,
                "turn debug mode off and drive it from an environment variable that defaults "
                "to off.",
            ),
        )


debug_and_cors_check = DebugAndCorsCheck()
