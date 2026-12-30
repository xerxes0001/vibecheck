"""Package policy, cache orchestration, and finding synthesis."""

from __future__ import annotations

import fnmatch
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor

from vibecheck.checks._package_inspect import (
    PackageLookup,
    _cache_get,
    _cache_set,
    _PredicateLookup,
    cache_key,
)
from vibecheck.checks._package_parse import LookupResult
from vibecheck.checks.base import fix_prompt_for, make_finding
from vibecheck.checks.manifest_parsers import PackageSpec
from vibecheck.checks.typosquat_data import closest_typosquat, normalize_package_name
from vibecheck.models import (
    Confidence,
    Finding,
    FindingCategory,
    PackageCheckReport,
    PackageRecord,
    ScannerKind,
    ScannerState,
    ScannerStatus,
    Severity,
)


def _is_trusted(name: str, patterns: Sequence[str]) -> bool:
    return any(fnmatch.fnmatchcase(name, pattern) for pattern in patterns)


def _online_registry_status(
    keys: Sequence[tuple[str, str]],
    resolved: Mapping[tuple[str, str], tuple[LookupResult, bool]],
) -> ScannerStatus:
    """Report honestly whether every online registry lookup completed."""
    unknown = 0
    for key in keys:
        result = resolved.get(key)
        if result is None or result[0].exists is None:
            unknown += 1
    if unknown:
        return ScannerStatus(
            name="package-registry",
            kind=ScannerKind.BUILTIN,
            status=ScannerState.FAILED,
            reason=(
                f"{unknown} of {len(keys)} package lookup(s) could not be confirmed"
            ),
        )
    return ScannerStatus(
        name="package-registry",
        kind=ScannerKind.BUILTIN,
        status=ScannerState.RAN,
        findings_count=0,
    )


class PackageIntel:
    """Turn parsed package declarations into records and redacted findings."""

    def __init__(
        self,
        *,
        lookup: PackageLookup | object | None = None,
        trusted_packages: Sequence[str] = (),
    ) -> None:
        if lookup is None:
            self.lookup: PackageLookup | object = PackageLookup()
        elif callable(getattr(lookup, "lookup", None)):
            self.lookup = lookup
        elif callable(lookup):
            self.lookup = _PredicateLookup(lookup)
        else:
            self.lookup = lookup
        self.trusted_packages = tuple(trusted_packages)

    def _resolve_lookups(
        self,
        keys: list[tuple[str, str]],
        *,
        cache: object,
    ) -> dict[tuple[str, str], tuple[LookupResult, bool]]:
        found: dict[tuple[str, str], tuple[LookupResult, bool]] = {}
        pending: list[tuple[str, str]] = []
        for key in keys:
            cached = _cache_get(cache, cache_key(*key))
            if cached is None:
                pending.append(key)
            else:
                found[key] = (cached, True)
        if not pending:
            return found

        lookup_method = self.lookup.lookup
        if len(pending) == 1:
            results = [lookup_method(*pending[0])]
        else:
            with ThreadPoolExecutor(max_workers=min(4, len(pending))) as executor:
                results = list(executor.map(lambda key: lookup_method(*key), pending))
        for key, raw_result in zip(pending, results, strict=True):
            result = (
                raw_result
                if isinstance(raw_result, LookupResult)
                else LookupResult(None, None, "unknown")
            )
            found[key] = (result, False)
            _cache_set(cache, cache_key(*key), result)
        return found

    def run(
        self,
        specs: Sequence[PackageSpec],
        *,
        offline: bool,
        cache: object = None,
    ) -> PackageCheckReport:
        """Check each declared package and produce an honest typed report."""
        ordered_specs = sorted(
            specs,
            key=lambda spec: (
                spec.ecosystem,
                spec.name,
                spec.declared_in,
                spec.line if spec.line is not None else 0,
            ),
        )
        unique_keys = sorted(
            {(normalize_package_name(spec.name, spec.ecosystem), spec.ecosystem) for spec in ordered_specs}
        )

        resolved: dict[tuple[str, str], tuple[LookupResult, bool]] = {}
        if offline:
            for key in unique_keys:
                resolved[key] = (LookupResult(None, None, "not_checked"), False)
            statuses = (
                ScannerStatus(
                    name="package-registry",
                    kind=ScannerKind.BUILTIN,
                    status=ScannerState.SKIPPED,
                    reason="offline mode; local typosquat data only",
                ),
            )
        else:
            resolved = self._resolve_lookups(unique_keys, cache=cache)
            statuses = (_online_registry_status(unique_keys, resolved),)

        records: list[PackageRecord] = []
        findings: list[Finding] = []
        for spec in ordered_specs:
            normalized_name = normalize_package_name(spec.name, spec.ecosystem)
            result, from_cache = resolved[(normalized_name, spec.ecosystem)]
            typosquat_of = (
                closest_typosquat(normalized_name, spec.ecosystem)
                if spec.direct
                else None
            )
            trusted = _is_trusted(spec.name, self.trusted_packages) or _is_trusted(
                normalized_name, self.trusted_packages
            )
            lookup_status = "cached" if from_cache else result.status
            records.append(
                PackageRecord(
                    name=spec.name,
                    ecosystem=spec.ecosystem,
                    declared_in=spec.declared_in,
                    version_spec=spec.version_spec,
                    exists=result.exists,
                    age_days=result.age_days,
                    typosquat_of=typosquat_of,
                    trusted=trusted,
                    lookup_status=lookup_status,
                )
            )
            if trusted:
                continue

            location = (
                f"{spec.declared_in}:{spec.line}"
                if spec.line is not None
                else spec.declared_in
            )
            if result.exists is False:
                registry = "PyPI" if spec.ecosystem == "pypi" else "npm"
                findings.append(
                    make_finding(
                        check="nonexistent-packages",
                        rule="nonexistent-package",
                        canonical_rule_id="vibecheck.supply-chain.nonexistent-package",
                        title=f"{spec.name} does not exist on {registry}",
                        severity=Severity.FIX_NOW,
                        confidence=Confidence.HIGH,
                        category=FindingCategory.SUPPLY_CHAIN,
                        file=spec.declared_in,
                        line=spec.line,
                        snippet=f"package {spec.name}",
                        symbol=spec.name,
                        explanation=(
                            f"{spec.declared_in} declares {spec.name}, but {registry} has no "
                            "package with that name. This is often an AI-hallucinated package."
                        ),
                        impact=(
                            "Installation fails, or someone who registers the unused name can "
                            " publish code that runs during install."
                        ),
                        fix_prompt=fix_prompt_for(
                            location,
                            f"replace {spec.name} with the real package name, or remove it if "
                            "the project does not need it.",
                        ),
                    )
                )
            if result.age_days is not None and 0 <= result.age_days < 30:
                findings.append(
                    make_finding(
                        check="nonexistent-packages",
                        rule="new-package",
                        canonical_rule_id="vibecheck.supply-chain.new-package",
                        title=f"{spec.name} was registered only {result.age_days} days ago",
                        severity=Severity.FIX_SOON,
                        confidence=Confidence.MEDIUM,
                        category=FindingCategory.SUPPLY_CHAIN,
                        file=spec.declared_in,
                        line=spec.line,
                        snippet=f"package {spec.name}",
                        symbol=spec.name,
                        explanation=(
                            f"Registry metadata says {spec.name} was first published "
                            f"{result.age_days} days ago, which is unusually new for a project "
                            "dependency."
                        ),
                        impact=(
                            "A brand-new package has no track record and can be a renamed or "
                            "look-alike package published to catch a typo."
                        ),
                        fix_prompt=fix_prompt_for(
                            location,
                            f"verify the publisher and registry page for {spec.name}, or use "
                            "the established package you intended.",
                        ),
                    )
                )
            if typosquat_of is not None:
                findings.append(
                    make_finding(
                        check="nonexistent-packages",
                        rule="typosquat",
                        canonical_rule_id="vibecheck.supply-chain.typosquat",
                        title=f"{spec.name} looks like a typo for {typosquat_of}",
                        severity=Severity.FIX_NOW,
                        confidence=Confidence.MEDIUM,
                        category=FindingCategory.SUPPLY_CHAIN,
                        file=spec.declared_in,
                        line=spec.line,
                        snippet=f"package {spec.name}",
                        symbol=spec.name,
                        explanation=(
                            f"{spec.name} is only a small spelling change from the popular "
                            f"package {typosquat_of}."
                        ),
                        impact=(
                            "Installing the wrong spelling can execute code from a package "
                            "controlled by someone else."
                        ),
                        fix_prompt=fix_prompt_for(
                            location,
                            f"confirm the exact package name; if you meant {typosquat_of}, "
                            "correct the spelling in the manifest.",
                        ),
                    )
                )

        statuses = (
            ScannerStatus(
                name=statuses[0].name,
                kind=statuses[0].kind,
                status=statuses[0].status,
                reason=statuses[0].reason,
                findings_count=len(findings),
            ),
        )
        return PackageCheckReport(
            packages=tuple(records),
            findings=tuple(findings),
            scanner_statuses=statuses,
        )


