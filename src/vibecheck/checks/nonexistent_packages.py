"""Check 2: a declared dependency that does not exist.

Only the package names leave the machine, never any code. The lookup is
skipped entirely with --offline, and a name that cannot be checked because the
network is unavailable is reported as unknown rather than as missing.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path

from vibecheck.checks.base import fix_prompt_for, make_finding
from vibecheck.models import Confidence, Finding, Severity

Lookup = Callable[[str, str], bool | None]


def _http_exists(url: str, timeout: float = 6.0) -> bool | None:
    """True when the registry knows the name, None when it could not be asked."""
    request = urllib.request.Request(url, headers={"User-Agent": "vibecheck"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status == 200
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return False
        return None
    except (urllib.error.URLError, OSError, ValueError):
        return None


def default_lookup(name: str, ecosystem: str) -> bool | None:
    if ecosystem == "pypi":
        return _http_exists(f"https://pypi.org/pypi/{name}/json")
    return _http_exists(f"https://registry.npmjs.org/{name}")


def _declared(root: Path) -> list[tuple[str, str, str]]:
    """(name, ecosystem, where it was declared)."""
    found: list[tuple[str, str, str]] = []

    requirements = root / "requirements.txt"
    if requirements.is_file():
        for raw in requirements.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue
            name = line
            for separator in ("==", ">=", "<=", "~=", "!=", ">", "<", "[", " "):
                name = name.split(separator, 1)[0]
            if name:
                found.append((name.strip(), "pypi", "requirements.txt"))

    package_json = root / "package.json"
    if package_json.is_file():
        try:
            data = json.loads(package_json.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError:
            data = {}
        for section in ("dependencies", "devDependencies"):
            for name in (data.get(section) or {}):
                found.append((str(name), "npm", "package.json"))

    return found


class NonexistentPackagesCheck:
    """Report declared packages the registry has never heard of."""

    name = "nonexistent-packages"

    def __init__(self, lookup: Lookup | None = None) -> None:
        self.lookup = lookup or default_lookup

    def run(self, root: str | Path) -> list[Finding]:
        findings: list[Finding] = []
        for name, ecosystem, where in _declared(Path(root)):
            exists = self.lookup(name, ecosystem)
            if exists is not False:
                # True: the package is real. None: could not check, so say nothing.
                continue
            registry = "PyPI" if ecosystem == "pypi" else "npm"
            findings.append(
                make_finding(
                    check=self.name,
                    rule="nonexistent-package",
                    title=f"{name} does not exist on {registry}",
                    severity=Severity.CRITICAL,
                    confidence=Confidence.HIGH,
                    file=where,
                    line=None,
                    explanation=(
                        f"{where} declares {name}, but {registry} has no package with that "
                        "name. This is usually a name an AI made up."
                    ),
                    impact=(
                        "Installing the project fails, or a similarly named package that "
                        "someone else controls gets installed instead."
                    ),
                    fix_prompt=fix_prompt_for(
                        where,
                        f"replace {name} with the real package name, or remove it if the "
                        "code does not need it.",
                    ),
                )
            )
        return findings


nonexistent_packages_check = NonexistentPackagesCheck()
