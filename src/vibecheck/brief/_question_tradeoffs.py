"""Architecture-boundary and small-app tradeoff question synthesis."""

from __future__ import annotations

from vibecheck.brief._question_common import (
    _DIFFICULTY_SEQUENCE,
    _Grounding,
    _node_files,
    _question,
)
from vibecheck.brief.models import (
    StudyDifficulty,
    StudyQuestion,
    StudyTopic,
)
from vibecheck.graph.models import (
    ClusterKind,
    ClusterSummary,
    EdgeKind,
    Layer,
    NodeKind,
)

_VIRTUAL_CLUSTER_LABELS = frozenset(
    {
        "config",
        "environment",
        "external service",
        "external services",
        "infra",
        "infrastructure",
        "infrastructure & config",
    }
)
_ARCHITECTURAL_LAYERS = frozenset(
    {Layer.API, Layer.CLIENT, Layer.DATA, Layer.LOGIC}
)


def _cluster_members(
    grounding: _Grounding,
    cluster: ClusterSummary,
) -> tuple[str, ...]:
    return cluster.members or tuple(
        node.id
        for node in grounding.graph.nodes
        if node.cluster == cluster.id
    )


def _is_virtual_cluster(cluster: ClusterSummary) -> bool:
    label = cluster.label.strip().casefold()
    return (
        cluster.kind is not ClusterKind.DIRECTORY
        or label in _VIRTUAL_CLUSTER_LABELS
        or cluster.root.strip().casefold() in {
            "external",
            "environment",
            "infra",
            "infrastructure",
        }
    )


def _is_deployment_cluster(
    grounding: _Grounding,
    cluster: ClusterSummary,
) -> bool:
    if _is_virtual_cluster(cluster):
        return False
    layers = {
        node.layer
        for node_id in _cluster_members(grounding, cluster)
        if (node := grounding.nodes_by_id.get(node_id)) is not None
        and node.layer in _ARCHITECTURAL_LAYERS
    }
    return len(layers) >= 2


def _small_app_questions(
    grounding: _Grounding,
) -> list[StudyQuestion]:
    questions: list[StudyQuestion] = []
    route = next(
        (
            node
            for node in sorted(
                grounding.graph.nodes,
                key=lambda item: (item.file, item.id),
            )
            if node.kind is NodeKind.API_ROUTE and node.file
        ),
        None,
    )
    if route is not None:
        same_file = [
            node
            for node in grounding.graph.nodes
            if node.file == route.file
        ]
        has_outbound = any(node.env_reads for node in same_file) or any(
            edge.kind is EdgeKind.CALLS_EXTERNAL
            and edge.source in {node.id for node in same_file}
            for edge in grounding.graph.edges
        )
        if has_outbound:
            made = _question(
                grounding,
                topic=StudyTopic.TRADEOFFS,
                difficulty=StudyDifficulty.CORE,
                files=(route.file,),
                routes=grounding.routes_for((route.file,)),
                question=(
                    f"In {route.file}, should route handlers stay coupled to "
                    "outbound HTTP calls and environment loading, or be isolated "
                    "behind client and configuration seams?"
                ),
                what_it_tests="Small-app modularity and dependency-boundary tradeoffs.",
                model_answer=(
                    f"The route and dependency setup are concentrated in {route.file}. "
                    "A strong answer weighs the simplicity of one module against "
                    "testability, configuration isolation, and clearer HTTP error handling."
                ),
                honest_gap_note=(
                    "The graph shows co-location, not team size, release cadence, "
                    "or expected growth."
                ),
                follow_up=(
                    "Which test becomes easier if outbound HTTP is isolated behind "
                    "a small client interface?"
                ),
            )
            if made is not None:
                questions.append(made)

    client_edge = next(
        (
            edge
            for edge in sorted(
                grounding.graph.edges,
                key=lambda item: (item.source, item.target, item.id),
            )
            if edge.kind is EdgeKind.CALLS_API
            and (source := grounding.nodes_by_id.get(edge.source)) is not None
            and source.layer is Layer.CLIENT
            and (target := grounding.nodes_by_id.get(edge.target)) is not None
            and target.kind is NodeKind.API_ROUTE
        ),
        None,
    )
    if client_edge is not None:
        source = grounding.nodes_by_id[client_edge.source]
        target = grounding.nodes_by_id[client_edge.target]
        files = tuple(
            file
            for file in (source.file, target.file)
            if file
        )
        made = _question(
            grounding,
            topic=StudyTopic.TRADEOFFS,
            difficulty=StudyDifficulty.DEEP_DIVE,
            files=files,
            routes=grounding.routes_for((target.file,)),
            question=(
                f"Should the browser client {source.file} stay tightly coupled "
                f"to the backend API contract in {target.file}, or should the "
                "contract be versioned?"
            ),
            what_it_tests="Frontend/backend contract ownership and change tradeoffs.",
            model_answer=(
                f"The graph links {source.file} to the backend route in "
                f"{target.file}. A strong answer weighs a simple shared contract "
                "against versioning, typed boundaries, and independent client releases."
            ),
            honest_gap_note=(
                "The graph records the call edge but not API versioning or "
                "compatibility guarantees."
            ),
            follow_up=(
                "What breaks first when the backend response shape changes?"
            ),
        )
        if made is not None:
            questions.append(made)

    if not questions:
        top_nodes = sorted(
            (node for node in grounding.graph.nodes if node.file),
            key=lambda item: (item.layer.value, item.file, item.id),
        )
        if top_nodes:
            node = top_nodes[0]
            made = _question(
                grounding,
                topic=StudyTopic.TRADEOFFS,
                difficulty=StudyDifficulty.CURVE_BALL,
                files=(node.file,),
                routes=grounding.routes_for((node.file,)),
                question=(
                    f"What boundary would you introduce around {node.file}, "
                    "and what complexity would that add?"
                ),
                what_it_tests="Modularity tradeoffs and boundary design.",
                model_answer=(
                    "A strong answer names the public contract, the hidden "
                    "implementation detail, and the cost of adding an interface."
                ),
                honest_gap_note=(
                    "No cross-cluster deployment seam was available, so this "
                    "question uses one representative file."
                ),
                follow_up=(
                    "What evidence would justify paying the cost of a new boundary?"
                ),
            )
            if made is not None:
                questions.append(made)
    return questions


def _tradeoffs_pool(grounding: _Grounding) -> list[StudyQuestion]:
    clusters = sorted(
        (
            cluster
            for cluster in grounding.graph.clusters
            if _is_deployment_cluster(grounding, cluster)
        ),
        key=lambda item: (
            -item.cross_edge_count,
            -item.internal_edge_count,
            item.id,
        ),
    )
    if len(clusters) < 2:
        return _small_app_questions(grounding)

    questions: list[StudyQuestion] = []
    for index, cluster in enumerate(clusters[:2]):
        files = _node_files(
            grounding,
            _cluster_members(grounding, cluster),
        )
        if not files:
            continue
        made = _question(
            grounding,
            topic=StudyTopic.TRADEOFFS,
            difficulty=_DIFFICULTY_SEQUENCE[index],
            files=files[:4],
            routes=grounding.routes_for(files),
            question=(
                f"Should {cluster.label} remain one deployment unit despite "
                f"{cluster.cross_edge_count} cross-boundary edge(s), or should "
                "those seams be split?"
            ),
            what_it_tests="Coupling versus deployment-unit tradeoffs.",
            model_answer=(
                f"{cluster.label} contains {cluster.node_count} node(s) and "
                f"{cluster.cross_edge_count} cross-boundary edge(s). A good "
                "answer weighs release independence and failure isolation "
                "against coordination cost and network boundaries."
            ),
            honest_gap_note=(
                "The graph does not capture team ownership, release cadence, "
                "or operational SLOs that determine the better boundary."
            ),
            follow_up=(
                "What observable symptom would show that this deployment split "
                "is too large or too small?"
            ),
        )
        if made is not None:
            questions.append(made)
    return questions


__all__ = ["_tradeoffs_pool"]
