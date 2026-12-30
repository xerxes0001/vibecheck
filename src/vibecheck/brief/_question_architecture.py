"""Failure-mode and architecture question pools for brief synthesis."""

from __future__ import annotations

from collections import Counter

from vibecheck.brief._question_common import (
    _DIFFICULTY_SEQUENCE,
    _clip,
    _Grounding,
    _node_files,
    _node_label,
    _node_subject,
    _question,
)
from vibecheck.brief.models import (
    StudyDifficulty,
    StudyQuestion,
    StudyTopic,
)
from vibecheck.graph.models import ClusterKind, EdgeKind, GraphNode, NodeKind
from vibecheck.models import Finding, FindingCategory


def _matching_timeout_finding(
    findings: tuple[Finding, ...],
    file: str,
    target: GraphNode,
) -> bool:
    identifiers = {
        target.label.strip().casefold(),
        target.id.strip().casefold(),
    }
    if target.id.startswith("external:"):
        identifiers.add(target.id.split(":", 1)[1].strip().casefold())
    for finding in findings:
        if (
            finding.file != file
            or "missing-outbound-timeout"
            not in finding.canonical_rule_id
        ):
            continue
        symbol = (finding.symbol or "").strip().casefold()
        if symbol and symbol in identifiers:
            return True
    return False


def _external_service_candidates(
    grounding: _Grounding,
) -> list[tuple[str, tuple[str, ...], str, bool]]:
    timeout_findings = tuple(
        finding
        for finding in grounding.findings
        if "missing-outbound-timeout" in finding.canonical_rule_id
    )
    candidates: list[tuple[str, tuple[str, ...], str, bool]] = []
    seen: set[tuple[str, str]] = set()
    for edge in sorted(
        grounding.graph.edges,
        key=lambda item: (item.source, item.target, item.id),
    ):
        if edge.kind is not EdgeKind.CALLS_EXTERNAL:
            continue
        source = grounding.nodes_by_id.get(edge.source)
        target = grounding.nodes_by_id.get(edge.target)
        if (
            source is None
            or not source.file
            or target is None
            or target.kind is not NodeKind.EXTERNAL_SERVICE
        ):
            continue
        service = _clip(target.label or target.id, 120)
        key = (source.file.casefold(), service.casefold())
        if not service or key in seen:
            continue
        seen.add(key)
        no_timeout = (
            "timeout=none" in edge.label.casefold()
            or _matching_timeout_finding(
                timeout_findings,
                source.file,
                target,
            )
        )
        candidates.append(
            (
                source.file,
                grounding.routes_for((source.file,)),
                service,
                no_timeout,
            )
        )
    return candidates


def _quality_failure_candidates(
    grounding: _Grounding,
) -> list[tuple[str, tuple[str, ...], str]]:
    candidates: list[tuple[str, tuple[str, ...], str]] = []
    seen: set[str] = set()
    for finding in grounding.findings:
        if (
            finding.file not in grounding.graph_files
            or finding.category is not FindingCategory.QUALITY
        ):
            continue
        rule = f"{finding.canonical_rule_id} {finding.rule}".lower()
        title = finding.title.lower()
        if "timeout" in rule or "debug" in rule:
            continue
        if not any(
            token in f"{rule} {title}"
            for token in ("swallowed", "try-except", "empty-handler", "caught and")
        ):
            continue
        if finding.file in seen:
            continue
        seen.add(finding.file)
        candidates.append(
            (
                finding.file,
                grounding.routes_for((finding.file,)),
                _clip(finding.title or finding.canonical_rule_id, 120).rstrip("."),
            )
        )
    return candidates


def _failure_modes_pool(grounding: _Grounding) -> list[StudyQuestion]:
    external = _external_service_candidates(grounding)
    quality = _quality_failure_candidates(grounding)
    questions: list[StudyQuestion] = []

    for index, (file, routes, service, no_timeout) in enumerate(
        external[:2]
    ):
        if no_timeout:
            question = (
                f"In `{file}`, the outbound request to `{service}` has no "
                f"timeout — what happens if `{service}` hangs indefinitely?"
            )
            what_it_tests = (
                "Failure-mode reasoning for an external dependency without "
                "a bounded timeout."
            )
            answer = (
                f"The graph connects {file} to {service} without a recorded "
                "timeout. A robust answer names the timeout, bounded retry "
                "policy, fallback response, and the signal that reports the failure."
            )
            follow_up = (
                f"What response should a user see when {service} hangs, and "
                "how would you test that path?"
            )
        else:
            question = (
                f"If {service} is slow or unavailable, how does {file} fail, "
                "and what timeout or fallback protects the user?"
            )
            what_it_tests = (
                "Failure-mode reasoning for an external dependency."
            )
            answer = (
                f"The graph connects {file} to {service}. A robust answer "
                "names the timeout, bounded retry policy, fallback response, "
                "and the observable signal that reports the failure."
            )
            follow_up = (
                f"What response should a user see when {service} fails, and "
                "how would you test that path?"
            )
        made = _question(
            grounding,
            topic=StudyTopic.FAILURE_MODES,
            difficulty=_DIFFICULTY_SEQUENCE[index],
            files=(file,),
            routes=routes,
            question=question,
            what_it_tests=what_it_tests,
            model_answer=answer,
            honest_gap_note=(
                "Timeout values and fallback behavior are not represented in "
                "the static graph and must be verified in source or runtime configuration."
            ),
            follow_up=follow_up,
        )
        if made is not None:
            questions.append(made)

    if len(questions) < 2:
        for file, routes, title in quality:
            made = _question(
                grounding,
                topic=StudyTopic.FAILURE_MODES,
                difficulty=_DIFFICULTY_SEQUENCE[len(questions)],
                files=(file,),
                routes=routes,
                question=(
                    f"In `{file}`, examine the swallowed-error finding: "
                    f"“{title}”. What hidden failure can this create, and how "
                    "should the error be logged or surfaced?"
                ),
                what_it_tests=(
                    "Failure visibility, error handling, and observability."
                ),
                model_answer=(
                    f"The finding reports that an error in {file} is discarded. "
                    "A good answer names the affected operation, the user-visible "
                    "failure mode, a bounded log or error response, and a test "
                    "that proves the error is no longer silent."
                ),
                honest_gap_note=(
                    "The static finding shows the swallowed error path but not "
                    "the runtime frequency or downstream business impact."
                ),
                follow_up=(
                    "What log field or response code would let an operator "
                    "diagnose this failure?"
                ),
            )
            if made is not None:
                questions.append(made)
            if len(questions) >= 2:
                break
    return questions


def _hotspot_nodes(grounding: _Grounding) -> list[tuple[int, GraphNode]]:
    in_degree: Counter[str] = Counter()
    out_degree: Counter[str] = Counter()
    for edge in grounding.graph.edges:
        out_degree[edge.source] += 1
        in_degree[edge.target] += 1
    ranked: list[tuple[int, str, str, str, GraphNode]] = []
    seen: set[str] = set()
    for node in grounding.graph.nodes:
        degree = in_degree[node.id] + out_degree[node.id]
        if degree <= 0 or not node.file or node.id in seen:
            continue
        seen.add(node.id)
        ranked.append((-degree, node.file, node.id, node.label, node))
    ranked.sort(key=lambda item: item[:4])
    return [(-item[0], item[4]) for item in ranked]


def _architecture_pool(grounding: _Grounding) -> list[StudyQuestion]:
    questions: list[StudyQuestion] = []
    seen_subjects: set[tuple[str, str]] = set()
    for _degree, node in _hotspot_nodes(grounding)[:4]:
        if len(questions) >= 2:
            break
        subject = _node_subject(grounding, node)
        identity = (
            ("route", node.id)
            if node.kind is NodeKind.API_ROUTE
            else ("file", node.file or node.id)
        )
        if identity in seen_subjects:
            continue
        seen_subjects.add(identity)
        index = len(questions)
        routes = grounding.routes_for((node.file,))
        degree = sum(
            1
            for edge in grounding.graph.edges
            if edge.source == node.id or edge.target == node.id
        )
        made = _question(
            grounding,
            topic=StudyTopic.ARCHITECTURE,
            difficulty=_DIFFICULTY_SEQUENCE[index],
            files=(node.file,),
            routes=routes,
            question=(
                f"What depends on {subject}, and what would break if its "
                f"interface changed? It has {degree} graph connection(s)."
            ),
            what_it_tests="Module responsibility, coupling, and change-impact reasoning.",
            model_answer=(
                f"{subject} has {degree} incoming and outgoing graph connections. "
                "A strong answer identifies its callers, downstream targets, and "
                "the contract that must remain stable during a refactor."
            ),
            honest_gap_note=(
                "Graph degree counts deterministic static edges and may omit "
                "dynamic imports, reflection, or runtime wiring."
            ),
            follow_up=(
                f"Which callers of {subject} need an integration test before "
                "this interface changes?"
            ),
        )
        if made is not None:
            questions.append(made)
    for cycle in grounding.graph.metrics.cycles:
        if len(questions) >= 3:
            break
        files = _node_files(grounding, cycle)
        if not files:
            continue
        routes = grounding.routes_for(files)
        cycle_labels = ", ".join(
            _node_label(grounding, item) for item in cycle[:4]
        )
        made = _question(
            grounding,
            topic=StudyTopic.ARCHITECTURE,
            difficulty=StudyDifficulty.DEEP_DIVE,
            files=files,
            routes=routes,
            question=(
                f"This dependency cycle spans {cycle_labels}. Which edge would "
                "you invert, and what boundary would that create?"
            ),
            what_it_tests="Dependency-cycle analysis and architectural refactoring.",
            model_answer=(
                "The graph reports a cycle across the grounded files. A good "
                "answer chooses one dependency to invert behind an interface "
                "and explains which layer should own it."
            ),
            honest_gap_note=(
                "The cycle is derived from static import and call edges; runtime "
                "initialization order is not represented."
            ),
            follow_up="What test would prove that the inverted dependency stays acyclic?",
        )
        if made is not None:
            questions.append(made)
        break
    real_clusters = [
        cluster
        for cluster in grounding.graph.clusters
        if cluster.kind is ClusterKind.DIRECTORY
        and cluster.label.strip().casefold() != "(root)"
    ]
    if len(questions) < 3 and len(real_clusters) >= 1:
        cluster = min(
            real_clusters,
            key=lambda item: (
                -item.cross_edge_count,
                -item.internal_edge_count,
                item.id,
            ),
        )
        member_ids = cluster.members or tuple(
            node.id
            for node in grounding.graph.nodes
            if node.cluster == cluster.id
        )
        files = _node_files(grounding, member_ids)
        made = _question(
            grounding,
            topic=StudyTopic.ARCHITECTURE,
            difficulty=StudyDifficulty.CURVE_BALL,
            files=files,
            routes=grounding.routes_for(files),
            question=(
                f"How cohesive is {cluster.label}, and which cross-module edge "
                "should become an explicit interface?"
            ),
            what_it_tests="Cluster cohesion and interface design.",
            model_answer=(
                f"{cluster.label} has {cluster.cross_edge_count} recorded "
                "cross-cluster edge(s). A good answer separates stable public "
                "contracts from internal implementation details."
            ),
            honest_gap_note=(
                "Cluster boundaries come from directory and graph heuristics, "
                "not team ownership or deployment boundaries."
            ),
            follow_up="Which files in this cluster change together in real commits?",
        )
        if made is not None:
            questions.append(made)
    return questions


__all__ = ["_architecture_pool", "_failure_modes_pool"]
