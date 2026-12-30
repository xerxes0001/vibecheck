"""Frozen RepoGraph 2.1 types and constants."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Final

from vibecheck.graph._model_constants import (
    DEFAULT_FINDING_COUNTS,
    REPO_GRAPH_SCHEMA_VERSION,
)
from vibecheck.models import Confidence, Severity


class NodeKind(str, Enum):
    ENTRYPOINT = "entrypoint"
    UI_PAGE = "ui_page"
    UI_COMPONENT = "ui_component"
    API_ROUTE = "api_route"
    SERVICE_MODULE = "service_module"
    DATA_MODEL = "data_model"
    EXTERNAL_SERVICE = "external_service"
    ENV_VAR = "env_var"
    INFRA_CONFIG = "infra_config"


class Layer(str, Enum):
    CLIENT = "client"
    API = "api"
    LOGIC = "logic"
    DATA = "data"
    EXTERNAL = "external"
    INFRA = "infra"


class EdgeKind(str, Enum):
    IMPORTS = "imports"
    CALLS_API = "calls_api"
    HANDLES_ROUTE = "handles_route"
    QUERIES_TABLE = "queries_table"
    CALLS_EXTERNAL = "calls_external"
    READS_ENV = "reads_env"
    GUARDED_BY_AUTH = "guarded_by_auth"
    CONFIGURED_BY = "configured_by"


class ClusterKind(str, Enum):
    DIRECTORY = "directory"
    LAYER = "layer"
    OTHER = "other"


class LensStatus(str, Enum):
    PASS = "pass"
    WARN = "warn"
    NEEDS_WORK = "needs_work"


LAYER_ORDER: Final[Mapping[Layer, int]] = MappingProxyType(
    {
        Layer.CLIENT: 0,
        Layer.API: 1,
        Layer.LOGIC: 2,
        Layer.DATA: 3,
        Layer.EXTERNAL: 4,
        Layer.INFRA: 5,
    }
)
NODE_KIND_ORDER: Final[Mapping[NodeKind, int]] = MappingProxyType(
    {
        NodeKind.ENTRYPOINT: 0,
        NodeKind.UI_PAGE: 1,
        NodeKind.UI_COMPONENT: 2,
        NodeKind.API_ROUTE: 3,
        NodeKind.SERVICE_MODULE: 4,
        NodeKind.DATA_MODEL: 5,
        NodeKind.EXTERNAL_SERVICE: 6,
        NodeKind.ENV_VAR: 7,
        NodeKind.INFRA_CONFIG: 8,
    }
)
EDGE_KIND_ORDER: Final[Mapping[EdgeKind, int]] = MappingProxyType(
    {
        EdgeKind.IMPORTS: 0,
        EdgeKind.HANDLES_ROUTE: 1,
        EdgeKind.CALLS_API: 2,
        EdgeKind.QUERIES_TABLE: 3,
        EdgeKind.CALLS_EXTERNAL: 4,
        EdgeKind.READS_ENV: 5,
        EdgeKind.GUARDED_BY_AUTH: 6,
        EdgeKind.CONFIGURED_BY: 7,
    }
)


@dataclass(frozen=True, slots=True, kw_only=True)
class GraphNode:
    id: str
    kind: NodeKind
    layer: Layer
    label: str
    file: str
    line: int | None = None
    cluster: str = ""
    role_summary: str = ""
    exports: tuple[str, ...] = ()
    env_reads: tuple[str, ...] = ()
    finding_ids: tuple[str, ...] = ()
    max_severity: Severity | None = None
    finding_counts: Mapping[str, int] = field(
        default_factory=lambda: MappingProxyType(dict(DEFAULT_FINDING_COUNTS))
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class GraphEdge:
    id: str
    source: str
    target: str
    kind: EdgeKind
    confidence: Confidence = Confidence.HIGH
    label: str = ""
    file: str = ""
    line: int | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class RequestFlow:
    id: str
    entry: str
    exit: str
    steps: tuple[str, ...] = ()
    method: str = ""
    path: str = ""
    guarded: bool = False
    risk: Severity | None = None
    risk_reason: str = ""
    finding_ids: tuple[str, ...] = ()
    env_reads: tuple[str, ...] = ()
    external_services: tuple[str, ...] = ()
    db_tables: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True, kw_only=True)
class ReadingStep:
    rank: int
    node_id: str
    file: str
    symbol: str = ""
    title: str = ""
    score: int = 0
    reasons: tuple[str, ...] = ()
    depends_on: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True, kw_only=True)
class ClusterSummary:
    id: str
    label: str
    kind: ClusterKind = ClusterKind.DIRECTORY
    root: str = ""
    node_count: int = 0
    file_count: int = 0
    internal_edge_count: int = 0
    cross_edge_count: int = 0
    finding_counts: Mapping[str, int] = field(
        default_factory=lambda: MappingProxyType(dict(DEFAULT_FINDING_COUNTS))
    )
    max_severity: Severity | None = None
    members: tuple[str, ...] = ()
    representative: str = ""


@dataclass(frozen=True, slots=True, kw_only=True)
class DegreeHotspot:
    node_id: str
    label: str
    layer: Layer
    degree: int


@dataclass(frozen=True, slots=True, kw_only=True)
class GraphMetrics:
    node_count: int = 0
    edge_count: int = 0
    layer_counts: Mapping[str, int] = field(default_factory=dict)
    kind_counts: Mapping[str, int] = field(default_factory=dict)
    confidence_counts: Mapping[str, int] = field(default_factory=dict)
    cycle_count: int = 0
    cycles: tuple[tuple[str, ...], ...] = ()
    orphan_node_ids: tuple[str, ...] = ()
    fan_in_hotspots: tuple[DegreeHotspot, ...] = ()
    fan_out_hotspots: tuple[DegreeHotspot, ...] = ()
    max_fan_in: int = 0
    max_fan_out: int = 0
    flow_count: int = 0
    cluster_count: int = 0
    file_count: int = 0
    unresolved_import_count: int = 0
    unresolved_api_call_count: int = 0
    incomplete: bool = False
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True, kw_only=True)
class LensScorecard:
    lens: str
    title: str
    status: LensStatus
    score: int
    finding_count: int = 0
    fix_now: int = 0
    fix_soon: int = 0
    minor: int = 0
    rationale: str = ""
    top_rules: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True, kw_only=True)
class RepoGraph:
    schema_version: str = REPO_GRAPH_SCHEMA_VERSION
    generated_at: str = ""
    target: str = ""
    nodes: tuple[GraphNode, ...] = ()
    edges: tuple[GraphEdge, ...] = ()
    flows: tuple[RequestFlow, ...] = ()
    reading_order: tuple[ReadingStep, ...] = ()
    clusters: tuple[ClusterSummary, ...] = ()
    metrics: GraphMetrics = GraphMetrics()
    lens_scorecards: tuple[LensScorecard, ...] = ()
    incomplete: bool = False

    def __post_init__(self) -> None:
        if self.schema_version != REPO_GRAPH_SCHEMA_VERSION:
            raise ValueError(
                f"unsupported repo graph schema_version: {self.schema_version!r}"
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class TraceNeighbor:
    node_id: str
    depth: int
    via_kind: str


@dataclass(frozen=True, slots=True, kw_only=True)
class TraceResult:
    query: str
    node: GraphNode | None = None
    match_count: int = 0
    upstream: tuple[TraceNeighbor, ...] = ()
    downstream: tuple[TraceNeighbor, ...] = ()
    flows: tuple[RequestFlow, ...] = ()
    edge_ids: tuple[str, ...] = ()
    env: tuple[str, ...] = ()
    external_services: tuple[str, ...] = ()
    db_tables: tuple[str, ...] = ()
    truncated: bool = False
