"""Manifest dependency records."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class PackageSpec:
    """One declared dependency and the file that declared it."""

    name: str
    ecosystem: str
    version_spec: str = ""
    declared_in: str = ""
    line: int | None = None
    direct: bool = True


@dataclass(frozen=True, slots=True, kw_only=True)
class DependencyEdge:
    """One explicit package-to-package edge discovered in a lockfile."""

    source: str
    target: str
    ecosystem: str
    direct: bool = True
    declared_in: str = ""

