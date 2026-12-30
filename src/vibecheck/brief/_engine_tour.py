"""Guided reading-tour assembly for the deterministic brief."""

from __future__ import annotations

from collections import defaultdict

from vibecheck.brief._engine_shared import _node_display, _unique_redacted
from vibecheck.brief.models import BRIEF_MAX_READING_STEPS, ReadingTourStep
from vibecheck.graph.models import Layer, NodeKind, RepoGraph
from vibecheck.models import Finding
from vibecheck.redaction import redact_text


def _reading_tour(
    graph: RepoGraph,
    findings: tuple[Finding, ...],
) -> tuple[ReadingTourStep, ...]:
    nodes_by_id = {node.id: node for node in graph.nodes}
    incoming: dict[str, list[str]] = defaultdict(list)
    outgoing: dict[str, list[str]] = defaultdict(list)
    for edge in graph.edges:
        outgoing[edge.source].append(edge.target)
        incoming[edge.target].append(edge.source)

    def labels(
        node_ids: list[str],
        *,
        current_file: str,
        current_id: str,
    ) -> tuple[str, ...]:
        values: list[str] = []
        for node_id in node_ids:
            if node_id == current_id:
                continue
            node = nodes_by_id.get(node_id)
            if node is None:
                values.append(redact_text(node_id))
                continue
            if node.file == current_file:
                label = redact_text(node.label).strip()
                if label and label != current_file:
                    values.append(label)
                continue
            if node.kind is NodeKind.API_ROUTE and node.label:
                values.append(redact_text(node.label))
                continue
            values.append(_node_display(node, node_id))
        return _unique_redacted(sorted(values), limit=8)

    tour: list[ReadingTourStep] = []
    ordered = sorted(graph.reading_order, key=lambda step: (step.rank, step.node_id))
    for number, reading_step in enumerate(
        ordered[:BRIEF_MAX_READING_STEPS], start=1
    ):
        node = nodes_by_id.get(reading_step.node_id)
        file = redact_text(
            reading_step.file or (node.file if node is not None else "")
        )
        layer = node.layer if node is not None else Layer.LOGIC
        reasons = _unique_redacted(reading_step.reasons)
        why_read_first = (
            "; ".join(reasons)
            if reasons
            else "It is a high-value entry in the deterministic reading order."
        )
        role = redact_text(node.role_summary).strip() if node is not None else ""
        exports = (
            tuple(redact_text(item) for item in node.exports if item)
            if node is not None
            else ()
        )
        if role and exports:
            what_it_owns = (
                f"{role.rstrip('.')}. Exports: {', '.join(exports)}."
            )
        elif role:
            what_it_owns = role.rstrip(".") + "."
        elif exports:
            what_it_owns = f"Exports: {', '.join(exports)}."
        else:
            what_it_owns = (
                "No exported symbols or role summary were recorded in the graph."
            )
        upstream_ids = [
            *incoming.get(reading_step.node_id, ()),
            *reading_step.depends_on,
        ]
        downstream_ids = outgoing.get(reading_step.node_id, [])
        node_finding_ids = set(node.finding_ids) if node is not None else set()
        risks = _unique_redacted(
            sorted(
                {
                    f"{redact_text(finding.title)}"
                    for finding in findings
                    if finding.id in node_finding_ids
                    or (finding.file and finding.file == file)
                }
            ),
            limit=3,
        )
        if not risks and node is not None and node.max_severity is not None:
            risks = (
                f"The graph marks this file with {node.max_severity.value} risk metadata.",
            )
        env_vars = (
            _unique_redacted(sorted(set(node.env_reads)))
            if node is not None
            else ()
        )
        prompt = (
            f"Without looking, explain what {file or 'this file'} owns, who "
            "calls it, and what would break if it changed."
        )
        if exports:
            prompt += f" Include the contract of {exports[0]}."
        tour.append(
            ReadingTourStep(
                step=number,
                file=file,
                layer=layer,
                why_read_first=redact_text(why_read_first),
                what_it_owns=redact_text(what_it_owns),
                upstream_callers=labels(
                    upstream_ids,
                    current_file=file,
                    current_id=reading_step.node_id,
                ),
                downstream_targets=labels(
                    downstream_ids,
                    current_file=file,
                    current_id=reading_step.node_id,
                ),
                env_vars=env_vars,
                key_risks=risks,
                check_understanding_prompt=redact_text(prompt),
            )
        )
    return tuple(tour)


__all__ = ["_reading_tour"]
