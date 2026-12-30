"""System overview assembly for the deterministic brief."""

from __future__ import annotations

from collections import Counter, defaultdict

from vibecheck.brief._engine_shared import _human_join, _unique_redacted
from vibecheck.brief.models import SystemOverview
from vibecheck.graph.models import (
    LAYER_ORDER,
    EdgeKind,
    NodeKind,
    RepoGraph,
)
from vibecheck.models import Finding, ScanReport, Severity
from vibecheck.redaction import redact_text


def _overview(
    graph: RepoGraph,
    scan_report: ScanReport,
    findings: tuple[Finding, ...],
) -> SystemOverview:
    stack = _unique_redacted(
        (
            *scan_report.profile.languages,
            *scan_report.profile.frameworks,
        )
    )
    layer_counts = Counter(node.layer for node in graph.nodes)
    layers = tuple(
        layer for layer in LAYER_ORDER if layer_counts.get(layer, 0)
    )
    layer_inventory = tuple(
        f"{layer.value}: {layer_counts[layer]}" for layer in layers
    )
    if not layers:
        architecture_pattern = (
            "No architecture pattern could be inferred from an empty graph."
        )
    elif len(layers) == 1:
        architecture_pattern = (
            f"Single-layer {layers[0].value} architecture."
        )
    else:
        architecture_pattern = (
            f"Layered architecture across {len(layers)} layers: "
            + " → ".join(layer.value for layer in layers)
            + "."
        )
    entrypoints = _unique_redacted(
        sorted(
            (
                node.file or node.label or node.id
                for node in graph.nodes
                if node.kind is NodeKind.ENTRYPOINT
            ),
            key=lambda item: (item,),
        ),
        limit=8,
    )
    external_services = _unique_redacted(
        sorted(
            {
                *(
                    node.label or node.file or node.id
                    for node in graph.nodes
                    if node.kind is NodeKind.EXTERNAL_SERVICE
                ),
                *(
                    service
                    for flow in graph.flows
                    for service in flow.external_services
                ),
            },
            key=lambda item: (item,),
        ),
        limit=20,
    )
    env_files: dict[str, set[str]] = defaultdict(set)
    for node in graph.nodes:
        for name in node.env_reads:
            if node.file:
                env_files[name].add(node.file)
        if node.kind is NodeKind.ENV_VAR:
            if node.file:
                env_files[node.label].add(node.file)
            else:
                env_files[node.label].add("")
    nodes_by_id = {node.id: node for node in graph.nodes}
    for edge in graph.edges:
        if edge.kind is EdgeKind.READS_ENV:
            source_node = nodes_by_id.get(edge.source)
            file = edge.file or (source_node.file if source_node else "")
            env_files[edge.label].add(file)
    for flow in graph.flows:
        fallback_file = ""
        entry_node = nodes_by_id.get(flow.entry)
        if entry_node is not None and entry_node.file:
            fallback_file = entry_node.file
        for name in flow.env_reads:
            if name not in env_files:
                env_files[name].add(fallback_file)
    env_contract_summary = tuple(
        f"{redact_text(name)}: read in {len(files or {''})} file(s)"
        for name, files in sorted(env_files.items())
        if name
    )
    route_count = sum(
        1 for node in graph.nodes if node.kind is NodeKind.API_ROUTE
    )
    stack_sentence = (
        "This repository is built with "
        + _human_join(stack)
        + "."
        if stack
        else "This repository has no detected language or framework metadata."
    )
    architecture_sentence = (
        f"Its graph shows {len(layers)} active layer(s), "
        f"{route_count} API route(s), and {len(graph.flows)} request flow(s)."
        if layers
        else "The current graph contains no indexed architecture nodes or flows."
    )
    readiness = scan_report.readiness
    fix_now = sum(
        1 for finding in findings if finding.severity is Severity.FIX_NOW
    )
    fix_soon = sum(
        1 for finding in findings if finding.severity is Severity.FIX_SOON
    )
    posture_sentence = (
        f"The current deploy posture is {redact_text(readiness.label or readiness.state.value)}, "
        f"with {fix_now} fix-now and {fix_soon} fix-soon finding(s)."
    )
    return SystemOverview(
        stack=stack,
        architecture_pattern=architecture_pattern,
        layer_inventory=layer_inventory,
        entrypoints=entrypoints,
        external_services=external_services,
        env_contract_summary=env_contract_summary,
        elevator_pitch=(
            f"{stack_sentence} {architecture_sentence} {posture_sentence}"
        ),
    )


__all__ = ["_overview"]
