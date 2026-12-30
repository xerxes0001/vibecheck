"""Bounded package existence, age, and typosquat intelligence."""

from __future__ import annotations

from vibecheck.checks._package_inspect import (
    PackageLookup,
    cache_key,
    lookup_package,
)
from vibecheck.checks._package_parse import LookupResult
from vibecheck.checks._package_policy import PackageIntel

__all__ = [
    "LookupResult",
    "PackageIntel",
    "PackageLookup",
    "cache_key",
    "lookup_package",
]
