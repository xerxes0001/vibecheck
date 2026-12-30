"""Shared deterministic graph, scan, lens, and file builders for brief tests."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

from vibecheck.filesystem import FileIndex, SourceFile
from vibecheck.graph.models import (
    ClusterSummary,
    EdgeKind,
    GraphEdge,
    GraphMetrics,
    GraphNode,
    Layer,
    LensScorecard,
    LensStatus,
    NodeKind,
    ReadingStep,
    RepoGraph,
    RequestFlow,
)
from vibecheck.lenses.registry import LensResult, LensRun
from vibecheck.models import (
    AIScanStatus,
    AIState,
    Confidence,
    DeployReadiness,
    DeployState,
    Finding,
    FindingCategory,
    ProjectProfile,
    ScannerKind,
    ScannerState,
    ScannerStatus,
    ScanReport,
    ScanSummary,
    Severity,
)


@dataclass(frozen=True, slots=True, kw_only=True)
class BriefSampleInputs:
    graph: RepoGraph
    scan_report: ScanReport
    lens_run: LensRun
    files: FileIndex


def file_index(
    files: dict[str, str] | None = None,
    *,
    root: Path = Path("/tmp/vibecheck-brief-fixture"),
    incomplete: bool = False,
) -> FileIndex:
    mapping = files or {
        "src/client.py": "from .orders import create_order\n",
        "src/orders.py": "def create_order():\n    return None\n",
        "src/db.py": "def insert_order():\n    return None\n",
        "src/worker.py": "def run_worker():\n    return None\n",
    }
    index = FileIndex(
        root=root,
        files=(
            SourceFile(
                path=root / relative,
                relative=relative,
                size=len(text.encode("utf-8")),
                sha256=f"{number:064x}",
                text=text,
            )
            for number, (relative, text) in enumerate(sorted(mapping.items()), start=1)
        ),
        incomplete=incomplete,
    )
    return index


def _scorecards(has_findings: bool = True) -> tuple[LensScorecard, ...]:
    architecture_status = LensStatus.WARN if has_findings else LensStatus.PASS
    architecture_score = 90 if has_findings else 100
    return (
        LensScorecard(
            lens="architecture",
            title="Architecture",
            status=architecture_status,
            score=architecture_score,
            finding_count=1 if has_findings else 0,
            fix_soon=1 if has_findings else 0,
            rationale=(
                "1 finding(s): 0 fix_now, 1 fix_soon, 0 minor."
                if has_findings
                else "No findings across 3 architecture rules."
            ),
            top_rules=(
                ("vibecheck.lens.architecture.god-module",)
                if has_findings
                else ()
            ),
        ),
        LensScorecard(
            lens="boundaries",
            title="Boundaries",
            status=LensStatus.PASS,
            score=100,
            rationale="No findings across 3 boundaries rules.",
        ),
        LensScorecard(
            lens="ops",
            title="Operations",
            status=LensStatus.PASS,
            score=100,
            rationale="No findings across 3 ops rules.",
        ),
        LensScorecard(
            lens="reliability",
            title="Reliability",
            status=LensStatus.PASS,
            score=100,
            rationale="No findings across 3 reliability rules.",
        ),
    )


def _finding(
    *,
    rule: str,
    file: str,
    severity: Severity,
    title: str = "Test finding",
    snippet: str = "return None",
    category: FindingCategory = FindingCategory.QUALITY,
) -> Finding:
    return Finding(
        tool="vibecheck",
        rule=rule,
        canonical_rule_id=f"vibecheck.test.{rule}",
        title=title,
        severity=severity,
        confidence=Confidence.HIGH,
        category=category,
        file=file,
        line=1,
        snippet=snippet,
        symbol="create_order",
        plain_explanation="A deterministic test finding.",
        what_could_happen="The application may behave unexpectedly.",
        fix_prompt=f"Fix {file}:1.",
    )


def sample_brief_inputs(*, include_secret: bool = False) -> BriefSampleInputs:
    secret_note = (
        'API_TOKEN="sk-test-1234567890abcdef"'
        if include_secret
        else "return None"
    )
    orders_finding = _finding(
        rule="large-module",
        file="src/orders.py",
        severity=Severity.FIX_SOON,
        title="Large order module",
        snippet=secret_note,
    )
    scan_finding = _finding(
        rule="hardcoded-secret",
        file="src/orders.py",
        severity=Severity.FIX_NOW,
        title="Hardcoded credential",
        snippet=secret_note,
        category=FindingCategory.SECRETS,
    )
    nodes = (
        GraphNode(
            id="file:src/client.py",
            kind=NodeKind.ENTRYPOINT,
            layer=Layer.CLIENT,
            label="client.py",
            file="src/client.py",
            cluster="cluster:src",
            role_summary="Sends order requests to the API.",
            exports=("loadItems",),
            finding_ids=(),
        ),
        GraphNode(
            id="route:orders",
            kind=NodeKind.API_ROUTE,
            layer=Layer.API,
            label="POST /orders",
            file="src/orders.py",
            line=5,
            cluster="cluster:src",
            role_summary="API route handled by create_order.",
            exports=("create_order",),
            env_reads=("API_TOKEN",),
            finding_ids=(scan_finding.id, orders_finding.id),
            max_severity=Severity.FIX_NOW,
            finding_counts={"fix_now": 1, "fix_soon": 1, "minor": 0},
        ),
        GraphNode(
            id="file:src/orders.py",
            kind=NodeKind.SERVICE_MODULE,
            layer=Layer.LOGIC,
            label="orders.py",
            file="src/orders.py",
            cluster="cluster:src",
            role_summary="Owns order creation and validation.",
            exports=("create_order",),
            env_reads=("API_TOKEN", "DATABASE_URL"),
            finding_ids=(scan_finding.id, orders_finding.id),
            max_severity=Severity.FIX_NOW,
            finding_counts={"fix_now": 1, "fix_soon": 1, "minor": 0},
        ),
        GraphNode(
            id="file:src/db.py",
            kind=NodeKind.DATA_MODEL,
            layer=Layer.DATA,
            label="db.py",
            file="src/db.py",
            cluster="cluster:src",
            role_summary="Writes order rows to the database.",
            exports=("insert_order",),
        ),
        GraphNode(
            id="service:payments",
            kind=NodeKind.EXTERNAL_SERVICE,
            layer=Layer.EXTERNAL,
            label="Payments API",
            file="src/orders.py",
            cluster="cluster:src",
            role_summary="External payment authorization service.",
        ),
        GraphNode(
            id="env:API_TOKEN",
            kind=NodeKind.ENV_VAR,
            layer=Layer.INFRA,
            label="API_TOKEN",
            file="src/orders.py",
            cluster="cluster:src",
            role_summary="API authentication token.",
        ),
        GraphNode(
            id="file:src/worker.py",
            kind=NodeKind.INFRA_CONFIG,
            layer=Layer.INFRA,
            label="worker.py",
            file="src/worker.py",
            cluster="cluster:ops",
            role_summary="Runs background order reconciliation.",
            exports=("run_worker",),
        ),
    )
    edges = (
        GraphEdge(
            id="e:client-order",
            source="file:src/client.py",
            target="file:src/orders.py",
            kind=EdgeKind.IMPORTS,
            confidence=Confidence.HIGH,
            label="create_order",
            file="src/client.py",
            line=1,
        ),
        GraphEdge(
            id="e:handle-route",
            source="file:src/orders.py",
            target="route:orders",
            kind=EdgeKind.HANDLES_ROUTE,
            confidence=Confidence.HIGH,
            label="POST",
            file="src/orders.py",
            line=5,
        ),
        GraphEdge(
            id="e:orders-db",
            source="file:src/orders.py",
            target="file:src/db.py",
            kind=EdgeKind.QUERIES_TABLE,
            confidence=Confidence.HIGH,
            label="orders",
            file="src/orders.py",
            line=8,
        ),
        GraphEdge(
            id="e:orders-payments",
            source="file:src/orders.py",
            target="service:payments",
            kind=EdgeKind.CALLS_EXTERNAL,
            confidence=Confidence.HIGH,
            label="payments.authorize",
            file="src/orders.py",
            line=9,
        ),
        GraphEdge(
            id="e:orders-env",
            source="file:src/orders.py",
            target="env:API_TOKEN",
            kind=EdgeKind.READS_ENV,
            confidence=Confidence.HIGH,
            label="API_TOKEN",
            file="src/orders.py",
            line=3,
        ),
        GraphEdge(
            id="e:orders-auth",
            source="route:orders",
            target="env:API_TOKEN",
            kind=EdgeKind.GUARDED_BY_AUTH,
            confidence=Confidence.HIGH,
            label="bearer",
            file="src/orders.py",
            line=4,
        ),
        GraphEdge(
            id="e:worker-orders",
            source="file:src/worker.py",
            target="file:src/orders.py",
            kind=EdgeKind.IMPORTS,
            confidence=Confidence.MEDIUM,
            label="create_order",
            file="src/worker.py",
            line=1,
        ),
    )
    flow = RequestFlow(
        id="flow:orders",
        entry="file:src/client.py",
        exit="file:src/db.py",
        steps=(
            "file:src/client.py",
            "route:orders",
            "file:src/orders.py",
            "service:payments",
            "file:src/db.py",
        ),
        method="POST",
        path="/orders",
        guarded=True,
        risk=Severity.FIX_NOW,
        risk_reason="fix_now finding in src/orders.py",
        finding_ids=(scan_finding.id,),
        env_reads=("API_TOKEN",),
        external_services=("Payments API",),
        db_tables=("orders",),
    )
    clusters = (
        ClusterSummary(
            id="cluster:src",
            label="src",
            root="src",
            node_count=6,
            file_count=4,
            internal_edge_count=6,
            cross_edge_count=1,
            max_severity=Severity.FIX_NOW,
            members=(
                "file:src/client.py",
                "route:orders",
                "file:src/orders.py",
                "file:src/db.py",
                "service:payments",
                "env:API_TOKEN",
            ),
            representative="file:src/orders.py",
        ),
        ClusterSummary(
            id="cluster:ops",
            label="ops",
            root="src/ops",
            node_count=1,
            file_count=1,
            cross_edge_count=1,
            members=("file:src/worker.py",),
            representative="file:src/worker.py",
        ),
    )
    metrics = GraphMetrics(
        node_count=len(nodes),
        edge_count=len(edges),
        layer_counts={
            "client": 1,
            "api": 1,
            "logic": 1,
            "data": 1,
            "external": 1,
            "infra": 2,
        },
        kind_counts={
            "entrypoint": 1,
            "api_route": 1,
            "service_module": 1,
            "data_model": 1,
            "external_service": 1,
            "env_var": 1,
            "infra_config": 1,
        },
        confidence_counts={"high": 6, "medium": 1},
        cycle_count=1,
        cycles=(("file:src/orders.py", "file:src/worker.py"),),
        orphan_node_ids=(),
        fan_in_hotspots=(),
        fan_out_hotspots=(),
        max_fan_in=3,
        max_fan_out=3,
        flow_count=1,
        cluster_count=2,
        file_count=4,
        warnings=("Unresolved import: samples.example",),
    )
    graph = RepoGraph(
        generated_at="2026-12-27T00:00:00Z",
        target="/private/workspace/messy-app",
        nodes=nodes,
        edges=edges,
        flows=(flow,),
        reading_order=(
            ReadingStep(
                rank=1,
                node_id="route:orders",
                file="src/orders.py",
                symbol="create_order",
                title="POST /orders",
                score=75,
                reasons=("defines 1 API routes", "fix_now finding"),
            ),
            ReadingStep(
                rank=2,
                node_id="file:src/db.py",
                file="src/db.py",
                symbol="insert_order",
                title="db.py",
                score=30,
                reasons=("queries 1 tables",),
            ),
        ),
        clusters=clusters,
        metrics=metrics,
        lens_scorecards=_scorecards(True),
    )
    findings = (scan_finding, orders_finding)
    readiness = DeployReadiness(
        state=DeployState.DO_NOT_DEPLOY,
        label="DO NOT DEPLOY — CRITICAL LEAKS",
        reasons=(
            "1 fix-now issue(s), including 1 leaked secret(s)",
            "1 fix-soon issue(s) to review before launch",
        ),
        fix_now_count=1,
        fix_soon_count=1,
        critical_secret_count=1,
    )
    scan_report = ScanReport(
        generated_at="2026-12-27T00:00:00Z",
        target="/private/workspace/messy-app",
        profile=ProjectProfile(
            root=".",
            languages=("Python",),
            frameworks=("Flask",),
            package_files=("requirements.txt",),
            file_count=4,
        ),
        findings=findings,
        scanner_statuses=(
            ScannerStatus(
                name="secrets",
                kind=ScannerKind.BUILTIN,
                status=ScannerState.RAN,
                findings_count=1,
            ),
        ),
        readiness=readiness,
        summary=ScanSummary(
            total=2,
            fix_now=1,
            fix_soon=1,
            high_confidence=2,
            scanners_ran=1,
        ),
        ai=AIScanStatus(),
    )
    lens_finding = _finding(
        rule="large-module",
        file="src/orders.py",
        severity=Severity.FIX_SOON,
        title="Large order module",
    )
    lens_results = tuple(
        LensResult(
            lens=card.lens,
            findings=(lens_finding,) if card.lens == "architecture" else (),
            scorecard=card,
        )
        for card in _scorecards(True)
    )
    lens_run = LensRun(
        findings=(lens_finding,),
        scorecards=_scorecards(True),
        results=lens_results,
    )
    files = file_index(
        {
            "src/client.py": "from .orders import create_order\n",
            "src/orders.py": (
                "from pathlib import Path\n\n"
                f"{secret_note}\n"
                "def create_order():\n"
                "    return None\n"
            ),
            "src/db.py": "def insert_order():\n    return None\n",
            "src/worker.py": "def run_worker():\n    return None\n",
        }
    )
    return BriefSampleInputs(
        graph=graph,
        scan_report=scan_report,
        lens_run=lens_run,
        files=files,
    )


def sparse_brief_inputs() -> BriefSampleInputs:
    node = GraphNode(
        id="file:main.py",
        kind=NodeKind.ENTRYPOINT,
        layer=Layer.LOGIC,
        label="main.py",
        file="main.py",
        role_summary="Application entrypoint.",
    )
    graph = RepoGraph(
        generated_at="2026-12-27T00:00:00Z",
        target="sparse",
        nodes=(node,),
        metrics=GraphMetrics(node_count=1, file_count=1),
        lens_scorecards=_scorecards(False),
    )
    scan_report = ScanReport(
        generated_at="2026-12-27T00:00:00Z",
        target="sparse",
        profile=ProjectProfile(root=".", languages=("Python",), file_count=1),
        readiness=DeployReadiness(
            state=DeployState.READY_TO_SHIP,
            label=DeployState.READY_TO_SHIP.value,
            reasons=("no fix-now or fix-soon issues were found",),
        ),
        summary=ScanSummary(scanners_ran=1),
    )
    lens_run = LensRun(
        scorecards=_scorecards(False),
        results=tuple(
            LensResult(lens=card.lens, scorecard=card)
            for card in _scorecards(False)
        ),
    )
    return BriefSampleInputs(
        graph=graph,
        scan_report=scan_report,
        lens_run=lens_run,
        files=file_index({"main.py": "print('hello')\n"}),
    )


def empty_brief_inputs() -> BriefSampleInputs:
    graph = RepoGraph(generated_at="2026-12-27T00:00:00Z", target="empty")
    scan_report = ScanReport(
        generated_at="2026-12-27T00:00:00Z",
        target="empty",
        profile=ProjectProfile(root="."),
        readiness=DeployReadiness(
            state=DeployState.READY_TO_SHIP,
            label=DeployState.READY_TO_SHIP.value,
        ),
        summary=ScanSummary(),
    )
    return BriefSampleInputs(
        graph=graph,
        scan_report=scan_report,
        lens_run=LensRun(),
        files=file_index({}),
    )


__all__ = [
    "BriefSampleInputs",
    "empty_brief_inputs",
    "file_index",
    "sample_brief_inputs",
    "sparse_brief_inputs",
]
