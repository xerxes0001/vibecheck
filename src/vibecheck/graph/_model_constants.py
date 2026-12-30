"""Numeric and naming limits for RepoGraph 2.1."""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

REPO_GRAPH_SCHEMA_VERSION: Final[str] = "2.1"
DEFAULT_FINDING_COUNTS: Final[Mapping[str, int]] = MappingProxyType(
    {"fix_now": 0, "fix_soon": 0, "minor": 0}
)
NODE_LABEL_MAX: Final[int] = 80
NODE_ROLE_MAX: Final[int] = 160
EDGE_LABEL_MAX: Final[int] = 80
MAX_FLOWS: Final[int] = 64
MAX_FLOW_STEPS: Final[int] = 32
MAX_TRACE_DEPTH: Final[int] = 6
READING_ORDER_LIMIT: Final[int] = 8
CLUSTER_LIMIT: Final[int] = 40
HOTSPOT_LIMIT: Final[int] = 10
EXPORT_LIMIT: Final[int] = 40
