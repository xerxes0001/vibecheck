"""Check 1: a package is imported but never declared as a dependency."""

from __future__ import annotations

import sys
from pathlib import Path

from vibecheck.checks.base import (
    CheckContext,
    coerce_context,
    fix_prompt_for,
    make_finding,
)
from vibecheck.filesystem import FileIndex
from vibecheck.graph.extractors.manifests import declared_package_names
from vibecheck.graph.extractors.project import declared_project_names
from vibecheck.graph.extractors.python import (
    iter_python_imports,
    local_module_names,
    top_level_module,
)
from vibecheck.models import Confidence, Finding, Severity
from vibecheck.rules import get_rule

_MANIFESTS = ("pyproject.toml", "requirements.txt", "setup.py", "setup.cfg", "Pipfile")


def _project_names(files: FileIndex) -> set[str]:
    return set(declared_project_names(files))


def _declared_packages(files: FileIndex) -> set[str]:
    """Every Python dependency name the snapshot declares, normalised."""
    declared = set(declared_package_names(files, ecosystem="pypi"))
    if declared:
        return declared

    _ = _MANIFESTS
    return set()


def _local_modules(files: FileIndex) -> set[str]:
    """Module names that exist inside the project itself."""
    local = _project_names(files)
    for module in local_module_names(files):
        local.add(module.lower())
        local.add(top_level_module(module).lower())
    return local


class UndeclaredImportsCheck:
    """Report imports of packages the project never declares."""

    name = "undeclared-imports"
    version = "2"
    rule_ids = ("vibecheck.quality.undeclared-import",)

    def run(self, target: CheckContext | str | Path) -> list[Finding]:
        context = coerce_context(target)
        has_manifest = any(
            source.path.name in _MANIFESTS
            for source in context.files.all_files
        )
        if not has_manifest:
            return []

        declared = _declared_packages(context.files)
        local = _local_modules(context.files)
        stdlib = set(sys.stdlib_module_names)
        findings: list[Finding] = []
        seen: set[tuple[str, str]] = set()

        for source in context.files.iter_text((".py",)):
            for ref in iter_python_imports(source):
                if ref.level != 0 or not ref.module:
                    continue
                module = ref.module
                top = top_level_module(module).lower()
                normalized_top = top.replace("_", "-")
                if (
                    not top
                    or top in stdlib
                    or top in local
                    or normalized_top in declared
                    or top in declared
                ):
                    continue
                key = (source.relative, top)
                if key in seen:
                    continue
                seen.add(key)
                location = f"{source.relative}:{ref.line}"
                findings.append(
                    make_finding(
                        check=self.name,
                        rule="undeclared-import",
                        canonical_rule_id="vibecheck.quality.undeclared-import",
                        title=f"{top} is imported but not declared as a dependency",
                        severity=Severity.FIX_SOON,
                        confidence=Confidence.HIGH,
                        file=source.relative,
                        line=ref.line,
                        snippet=f"import {module}",
                        symbol=top,
                        explanation=(
                            f"{source.relative} imports {module}, but {top} does not "
                            "appear in the project's declared dependencies."
                        ),
                        impact=(
                            "On a fresh machine the import fails with ModuleNotFoundError, "
                            "so the app will not start even though it works on the machine "
                            "where the package happens to be installed."
                        ),
                        fix_prompt=fix_prompt_for(
                            location,
                            f"add {top} to the project's dependencies (pyproject.toml or "
                            "requirements.txt) at the version the code needs, or remove the "
                            "import if it is not used.",
                        ),
                    )
                )
        return findings


undeclared_imports_check = UndeclaredImportsCheck()
CHECKS = (undeclared_imports_check,)
RULE_METADATA = (get_rule("vibecheck.quality.undeclared-import"),)

__all__ = [
    "CHECKS",
    "RULE_METADATA",
    "UndeclaredImportsCheck",
    "undeclared_imports_check",
]
