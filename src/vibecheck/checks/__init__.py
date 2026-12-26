"""VibeCheck's own checks: the mistakes AI-written code tends to make."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from vibecheck.checks.base import Check
from vibecheck.checks.debug_and_cors import DebugAndCorsCheck, debug_and_cors_check
from vibecheck.checks.env_files import (
    EnvMissingFromExampleCheck,
    EnvNotIgnoredCheck,
    env_missing_from_example_check,
    env_not_ignored_check,
)
from vibecheck.checks.hardcoded_secrets import HardcodedSecretsCheck, hardcoded_secrets_check
from vibecheck.checks.nonexistent_packages import (
    NonexistentPackagesCheck,
    nonexistent_packages_check,
)
from vibecheck.checks.orphan_api_routes import OrphanApiRoutesCheck, orphan_api_routes_check
from vibecheck.checks.placeholders import PlaceholdersCheck, placeholders_check
from vibecheck.checks.swallowed_errors import SwallowedErrorsCheck, swallowed_errors_check
from vibecheck.checks.undeclared_imports import UndeclaredImportsCheck, undeclared_imports_check
from vibecheck.models import Finding


def run_checks(root: str | Path, *, offline: bool = False) -> tuple[list[Finding], list[tuple[str, str, str]]]:
    """Run every built-in check and report what each one did."""
    checks: Sequence[Check] = (
        undeclared_imports_check,
        placeholders_check,
        swallowed_errors_check,
        hardcoded_secrets_check,
        orphan_api_routes_check,
        env_missing_from_example_check,
        env_not_ignored_check,
        debug_and_cors_check,
    )
    if not offline:
        checks = (*checks, nonexistent_packages_check)

    findings: list[Finding] = []
    statuses: list[tuple[str, str, str]] = []
    for check in checks:
        try:
            results = check.run(root)
        except Exception as error:  # noqa: BLE001 - one bad check must not stop the scan
            statuses.append((check.name, "failed", str(error)[:160]))
            continue
        statuses.append((check.name, "ran", ""))
        findings.extend(results)

    if offline:
        statuses.append(("nonexistent-packages", "skipped", "offline mode"))

    return findings, statuses


__all__ = [
    "Check",
    "DebugAndCorsCheck",
    "EnvMissingFromExampleCheck",
    "EnvNotIgnoredCheck",
    "HardcodedSecretsCheck",
    "NonexistentPackagesCheck",
    "OrphanApiRoutesCheck",
    "PlaceholdersCheck",
    "SwallowedErrorsCheck",
    "UndeclaredImportsCheck",
    "run_checks",
]
