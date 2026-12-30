"""VibeCheck's own checks: the mistakes AI-written code tends to make."""

from __future__ import annotations

import dataclasses
import importlib
import pkgutil
from collections.abc import Iterable
from pathlib import Path

from vibecheck.checks.base import (
    _CURRENT_INDEX,
    Check,
    CheckContext,
    CheckResult,
    build_check_context,
)
from vibecheck.filesystem import FileIndex, ScanInterrupted
from vibecheck.models import (
    Finding,
    ScannerKind,
    ScannerState,
    ScannerStatus,
)
from vibecheck.redaction import redact_findings, redact_text

# Rule IDs the v1 check bodies can emit, used while their modules still use
# the v1 ``run(root)`` signature. Wave 2 check modules declare their own.
_LEGACY_RULE_IDS: dict[str, tuple[str, ...]] = {
    "undeclared-imports": ("vibecheck.quality.undeclared-import",),
    "nonexistent-packages": ("vibecheck.supply-chain.nonexistent-package",),
    "placeholders": (
        "vibecheck.quality.placeholder",
        "vibecheck.quality.empty-function",
    ),
    "swallowed-errors": ("vibecheck.quality.swallowed-error",),
    "hardcoded-secrets": ("vibecheck.secrets.hardcoded",),
    "orphan-api-routes": ("vibecheck.quality.orphan-api-route",),
    "env-missing-from-example": ("vibecheck.quality.undocumented-env",),
    "env-not-ignored": ("vibecheck.secrets.unignored-env-file",),
    "debug-and-cors": (
        "vibecheck.quality.debug-enabled",
        "vibecheck.auth.open-cors",
    ),
}


class _LegacyCheckAdapter:
    """Wrap a v1 ``run(root)`` check object in the v2 Check protocol."""

    def __init__(self, inner: object) -> None:
        self._inner = inner
        self.name = str(inner.name)
        self.version = str(getattr(inner, "version", "1"))
        self.rule_ids = _LEGACY_RULE_IDS.get(self.name, ())

    def run(self, context: CheckContext) -> list[Finding]:
        previous = getattr(_CURRENT_INDEX, "value", None)
        _CURRENT_INDEX.value = context.files
        try:
            findings = self._inner.run(context.root)
        finally:
            _CURRENT_INDEX.value = previous
        return redact_findings(findings)


def validate_checks(checks: Iterable[object]) -> tuple[object, ...]:
    """Validate that check names and rule IDs are unique and well formed."""
    validated: list[object] = []
    names: set[str] = set()
    rule_ids: set[str] = set()
    for check in checks:
        name = getattr(check, "name", None)
        if not isinstance(name, str) or not name.strip():
            raise RuntimeError("check name must be a non-empty string")
        if name in names:
            raise RuntimeError(f"duplicate check name: {name}")
        names.add(name)
        version = getattr(check, "version", None)
        if not isinstance(version, str) or not version.strip():
            raise RuntimeError(f"check {name} must declare a version")
        declared = getattr(check, "rule_ids", None)
        if not isinstance(declared, tuple):
            raise TypeError(f"check {name} must declare rule_ids as a tuple")
        for rule_id in declared:
            if not isinstance(rule_id, str) or not rule_id:
                raise RuntimeError(f"check {name} declared an empty rule id")
            if rule_id in rule_ids:
                raise RuntimeError(f"duplicate rule id: {rule_id}")
            rule_ids.add(rule_id)
        validated.append(check)
    return tuple(validated)


def _legacy_instances(module: object) -> list[object]:
    instances: list[object] = []
    namespace = vars(module)
    for attribute in sorted(namespace):
        value = namespace[attribute]
        if isinstance(value, type):
            continue
        name = getattr(value, "name", None)
        runner = getattr(value, "run", None)
        if not isinstance(name, str) or not callable(runner):
            continue
        if getattr(type(value), "__module__", "") != getattr(module, "__name__", ""):
            continue
        instances.append(value)
    return instances


def iter_checks() -> tuple[Check, ...]:
    """Discover checks inside ``vibecheck.checks`` in deterministic order."""
    discovered: list[object] = []
    for info in sorted(pkgutil.iter_modules(__path__), key=lambda item: item.name):
        if info.name == "base" or info.name.startswith("_"):
            continue
        module = importlib.import_module(f"vibecheck.checks.{info.name}")
        declared = getattr(module, "CHECKS", None)
        if declared is not None:
            discovered.extend(declared)
            continue
        for instance in _legacy_instances(module):
            discovered.append(_LegacyCheckAdapter(instance))
    validated = validate_checks(discovered)
    return tuple(sorted(validated, key=lambda check: check.name))  # type: ignore[attr-defined]


def run_checks(
    root: str | Path,
    *,
    offline: bool = False,
) -> tuple[list[Finding], list[ScannerStatus]]:
    """Run every built-in check once (compatibility wrapper for tests)."""
    context = build_check_context(root, offline=offline)
    findings: list[Finding] = []
    statuses: list[ScannerStatus] = []
    for check in iter_checks():
        try:
            raw_result = check.run(context)
            extra_status: ScannerStatus | None = None
            if isinstance(raw_result, CheckResult):
                produced = list(raw_result.findings)
                extra_status = raw_result.status
            else:
                produced = list(raw_result)
        except ScanInterrupted as error:
            statuses.append(
                ScannerStatus(
                    name=check.name,
                    kind=ScannerKind.BUILTIN,
                    status=ScannerState.TIMED_OUT,
                    reason="scan timed out" if error.timed_out else "scan cancelled",
                )
            )
            continue
        except Exception as error:  # noqa: BLE001 - one bad check must not stop the scan
            statuses.append(
                ScannerStatus(
                    name=check.name,
                    kind=ScannerKind.BUILTIN,
                    status=ScannerState.FAILED,
                    reason=redact_text(str(error))[:160] or "check failed",
                )
            )
            continue
        redacted = redact_findings(produced)
        statuses.append(
            ScannerStatus(
                name=check.name,
                kind=ScannerKind.BUILTIN,
                status=ScannerState.RAN,
                findings_count=len(redacted),
            )
        )
        if extra_status is not None:
            statuses.append(
                dataclasses.replace(
                    extra_status,
                    reason=redact_text(extra_status.reason)[:160],
                )
            )
        findings.extend(redacted)
    return findings, statuses


__all__ = [
    "Check",
    "CheckContext",
    "CheckResult",
    "FileIndex",
    "build_check_context",
    "iter_checks",
    "run_checks",
    "validate_checks",
]
