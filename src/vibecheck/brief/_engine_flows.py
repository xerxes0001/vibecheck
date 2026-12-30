"""Request-flow walkthrough assembly for the deterministic brief."""

from __future__ import annotations

from vibecheck.brief._engine_shared import (
    _RISK_SORT_RANK,
    _SEVERITY_ORDER,
    _human_join,
    _node_display,
    _unique_redacted,
)
from vibecheck.brief.models import BRIEF_MAX_FLOWS, FlowWalkthrough
from vibecheck.graph.models import GraphNode, NodeKind, RepoGraph, RequestFlow
from vibecheck.models import Finding
from vibecheck.redaction import redact_text


def _flow_title(
    flow: RequestFlow,
    nodes_by_id: dict[str, GraphNode],
) -> str:
    method = redact_text(flow.method).strip()
    path = redact_text(flow.path).strip()
    if path:
        return f"{method.upper()} {path}" if method else path
    return (
        f"{_node_display(nodes_by_id.get(flow.entry), flow.entry)} to "
        f"{_node_display(nodes_by_id.get(flow.exit), flow.exit)}"
    )


def _flow_steps(
    flow: RequestFlow,
    nodes_by_id: dict[str, GraphNode],
) -> tuple[str, ...]:
    steps: list[str] = []
    represented_env: set[str] = set()
    represented_external: set[str] = set()
    position = 0
    while position < len(flow.steps):
        node_id = flow.steps[position]
        node = nodes_by_id.get(node_id)
        if node is None:
            steps.append(f"Execution moves through {redact_text(node_id)}.")
            position += 1
            continue
        if node.kind is NodeKind.ENV_VAR:
            names: list[str] = []
            while position < len(flow.steps):
                current = nodes_by_id.get(flow.steps[position])
                if current is None or current.kind is not NodeKind.ENV_VAR:
                    break
                name = redact_text(current.label).strip()
                if name and name not in names:
                    names.append(name)
                position += 1
            represented_env.update(names)
            if names:
                steps.append(
                    "The flow reads environment variable(s) "
                    + _human_join(tuple(names))
                    + "."
                )
            continue
        display = _node_display(node, node_id)
        if node.kind is NodeKind.API_ROUTE:
            route = f"{flow.method.upper()} {redact_text(node.label)}".strip()
            sentence = f"The HTTP route {route} is defined in {display}."
        elif node.id == flow.entry and node.layer.value == "client":
            sentence = f"The browser client {display} starts the request."
        elif node.kind is NodeKind.ENTRYPOINT:
            sentence = f"The request or event enters through {display}."
        elif node.kind is NodeKind.EXTERNAL_SERVICE:
            service = redact_text(node.label).strip()
            represented_external.add(service)
            sentence = f"The flow calls the external service {service}."
        elif node.kind is NodeKind.DATA_MODEL:
            sentence = f"The flow reaches {redact_text(node.label)} through {display}."
        else:
            role = redact_text(node.role_summary).strip()
            sentence = (
                f"{display} {role}".rstrip(".")
                if role
                else f"Execution moves through {display}."
            )
            if not sentence.endswith("."):
                sentence += "."
        steps.append(sentence)
        position += 1
    missing_env = sorted(set(flow.env_reads) - represented_env)
    if missing_env:
        steps.append(
            "The flow reads environment configuration "
            + _human_join(_unique_redacted(missing_env))
            + "."
        )
    missing_external = sorted(
        set(flow.external_services) - represented_external
    )
    if missing_external:
        steps.append(
            "The flow depends on external service(s) "
            + _human_join(_unique_redacted(missing_external))
            + "."
        )
    if flow.db_tables and not any(
        node.kind is NodeKind.DATA_MODEL
        for node_id in flow.steps
        if (node := nodes_by_id.get(node_id)) is not None
    ):
        steps.append(
            "The flow touches data table(s) "
            + _human_join(_unique_redacted(sorted(flow.db_tables)))
            + "."
        )
    cleaned = _unique_redacted(steps)
    if cleaned:
        return cleaned
    return ("The graph records this flow but provides no step details.",)


def _flow_risks(
    flow: RequestFlow,
    nodes_by_id: dict[str, GraphNode],
    findings_by_id: dict[str, Finding],
) -> tuple[str, ...]:
    risks: list[str] = []
    if flow.risk_reason:
        risks.append(redact_text(flow.risk_reason))
    finding_ids = set(flow.finding_ids)
    for node_id in flow.steps:
        node = nodes_by_id.get(node_id)
        if node is not None:
            finding_ids.update(node.finding_ids)
    for finding in sorted(
        (
            findings_by_id[finding_id]
            for finding_id in finding_ids
            if finding_id in findings_by_id
        ),
        key=lambda item: (
            _SEVERITY_ORDER.get(item.severity, 9),
            item.file or "",
            item.line or 0,
            item.id,
        ),
    ):
        location = finding.file or "project"
        risks.append(
            f"{redact_text(finding.title)} in {redact_text(location)}"
        )
    return _unique_redacted(risks, limit=5)


def _flow_walkthroughs(
    graph: RepoGraph,
    findings: tuple[Finding, ...],
) -> tuple[FlowWalkthrough, ...]:
    nodes_by_id = {node.id: node for node in graph.nodes}
    findings_by_id = {finding.id: finding for finding in findings}
    ordered = sorted(
        graph.flows,
        key=lambda flow: (
            _RISK_SORT_RANK.get(flow.risk, 3),
            flow.entry,
            flow.exit,
            flow.method,
            flow.path,
            flow.id,
        ),
    )
    walkthroughs: list[FlowWalkthrough] = []
    for flow in ordered[:BRIEF_MAX_FLOWS]:
        has_route = bool(
            flow.path
            or any(
                (node := nodes_by_id.get(node_id)) is not None
                and node.kind is NodeKind.API_ROUTE
                for node_id in (flow.entry, flow.exit, *flow.steps)
            )
        )
        auth_status = (
            "guarded"
            if flow.guarded
            else "unguarded"
            if has_route
            else "unknown"
        )
        walkthroughs.append(
            FlowWalkthrough(
                id=redact_text(flow.id),
                title=_flow_title(flow, nodes_by_id),
                entry=_node_display(
                    nodes_by_id.get(flow.entry), flow.entry
                ),
                exit=_node_display(nodes_by_id.get(flow.exit), flow.exit),
                method=redact_text(flow.method),
                path=redact_text(flow.path),
                steps=_flow_steps(flow, nodes_by_id),
                auth_status=auth_status,
                env_vars=_unique_redacted(sorted(set(flow.env_reads))),
                risks=_flow_risks(flow, nodes_by_id, findings_by_id),
                risk=flow.risk,
            )
        )
    return tuple(walkthroughs)


__all__ = ["_flow_walkthroughs"]
