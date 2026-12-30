"""Check 2: a declared dependency that does not exist.

Only the package names leave the machine, never any code. The lookup is
skipped entirely with --offline, and a name that cannot be checked because the
network is unavailable is reported as unknown rather than as missing.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path

from vibecheck.checks.base import (
    CheckContext,
    CheckResult,
    fix_prompt_for,
    make_finding,
)
from vibecheck.checks.manifest_parsers import parse_manifests
from vibecheck.checks.package_intel import LookupResult, PackageIntel
from vibecheck.models import Confidence, Finding, Severity
from vibecheck.rules import get_rule

Lookup = Callable[[str, str], bool | None]


def _is_https_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    return parsed.scheme.lower() == "https" and bool(parsed.hostname)


def _http_exists(url: str, timeout: float = 6.0) -> bool | None:
    """True when the registry knows the name, None when it could not be asked."""
    if not _is_https_url(url):
        return None
    request = urllib.request.Request(url, headers={"User-Agent": "vibecheck"})
    opener = urllib.request.build_opener()
    try:
        with opener.open(request, timeout=timeout) as response:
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
    """Report missing, brand-new, and look-alike packages.

    The v1 ``run(root)`` entry point remains available as a compatibility
    adapter; Wave 2 callers pass a ``CheckContext`` so every manifest parser and
    the offline typosquat catalogue are used.
    """

    name = "nonexistent-packages"
    version = "3"
    rule_ids = (
        "vibecheck.supply-chain.nonexistent-package",
        "vibecheck.supply-chain.new-package",
        "vibecheck.supply-chain.typosquat",
    )

    def __init__(self, lookup: Lookup | None = None) -> None:
        self.lookup = lookup or default_lookup
        self._registry_cache: dict[str, LookupResult] = {}

    def run(self, target: CheckContext | str | Path) -> list[Finding] | CheckResult:
        if isinstance(target, CheckContext):
            return self._run_context(target)
        return self._run_legacy(Path(target))

    def _run_context(self, context: CheckContext) -> list[Finding] | CheckResult:
        specs = parse_manifests(context.files)
        if not specs:
            return []
        lookup = self.lookup if self.lookup is not default_lookup else None
        report = PackageIntel(
            lookup=lookup,
            trusted_packages=context.config.trusted_packages,
        ).run(
            specs,
            offline=context.config.offline,
            cache=self._registry_cache,
        )
        if not report.scanner_statuses:
            return list(report.findings)
        return CheckResult(
            status=report.scanner_statuses[0],
            findings=tuple(report.findings),
        )

    def _run_legacy(self, root: Path) -> list[Finding]:
        findings: list[Finding] = []
        for name, ecosystem, where in _declared(root):
            exists = self.lookup(name, ecosystem)
            if exists is not False:
                # True: the package is real. None: could not check, so say nothing.
                continue
            registry = "PyPI" if ecosystem == "pypi" else "npm"
            findings.append(
                make_finding(
                    check=self.name,
                    rule="nonexistent-package",
                    canonical_rule_id="vibecheck.supply-chain.nonexistent-package",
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
CHECKS = (nonexistent_packages_check,)
RULE_METADATA = (
    get_rule("vibecheck.supply-chain.nonexistent-package"),
    get_rule("vibecheck.supply-chain.new-package"),
    get_rule("vibecheck.supply-chain.typosquat"),
)

__all__ = [
    "CHECKS",
    "RULE_METADATA",
    "NonexistentPackagesCheck",
    "nonexistent_packages_check",
]
