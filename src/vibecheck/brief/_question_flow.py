"""Data-flow and security question pools for brief synthesis."""

from __future__ import annotations

from vibecheck.brief._question_common import (
    _DIFFICULTY_SEQUENCE,
    _clip,
    _flow_rank,
    _flow_route,
    _Grounding,
    _node_files,
    _node_label,
    _node_subject,
    _question,
)
from vibecheck.brief.models import StudyDifficulty, StudyQuestion, StudyTopic
from vibecheck.graph.models import NodeKind
from vibecheck.models import FindingCategory


def _flow_trace(grounding: _Grounding, flow: object) -> str:
    labels: list[str] = []
    route_file = ""
    for node_id in getattr(flow, "steps", ()):
        node = grounding.nodes_by_id.get(node_id)
        if node is None:
            label = _clip(str(node_id), 120)
        elif node.kind is NodeKind.ENV_VAR:
            continue
        elif node.kind is NodeKind.API_ROUTE:
            label = _node_subject(grounding, node)
            route_file = node.file or ""
        elif (
            route_file
            and node.file == route_file
            and node.kind is not NodeKind.EXTERNAL_SERVICE
        ):
            continue
        elif node.kind in {
            NodeKind.EXTERNAL_SERVICE,
            NodeKind.DATA_MODEL,
        }:
            label = _clip(str(node.label), 120)
        else:
            label = _node_subject(grounding, node)
        if label and (not labels or labels[-1] != label):
            labels.append(label)
    return " → ".join(labels)


def _data_flow_pool(grounding: _Grounding) -> list[StudyQuestion]:
    questions: list[StudyQuestion] = []
    flows = sorted(grounding.graph.flows, key=_flow_rank)[:3]
    for index, flow in enumerate(flows):
        files = _node_files(
            grounding,
            (flow.entry, flow.exit, *flow.steps),
        )
        route = _flow_route(flow)
        routes = (route,) if route else ()
        entry = _node_label(grounding, flow.entry)
        exit_label = _node_label(grounding, flow.exit)
        trace = _flow_trace(grounding, flow)
        destination = trace or route or f"{entry} to {exit_label}"
        contexts: list[str] = []
        if getattr(flow, "external_services", ()):
            contexts.append(
                "external services " + ", ".join(flow.external_services)
            )
        if getattr(flow, "db_tables", ()):
            contexts.append("tables " + ", ".join(flow.db_tables))
        if getattr(flow, "env_reads", ()):
            contexts.append("environment names " + ", ".join(flow.env_reads))
        answer = (
            f"The graph traces {destination} through "
            f"{len(files)} graph-grounded file(s)."
        )
        if contexts:
            answer += " It touches " + "; ".join(contexts) + "."
        gap = (
            "The route contract is absent from the graph, so this trace may "
            "start at a non-HTTP entrypoint."
            if not route
            else "Static graph edges do not prove runtime branch order, "
            "middleware order, or retry behavior."
        )
        made = _question(
            grounding,
            topic=StudyTopic.DATA_FLOW,
            difficulty=_DIFFICULTY_SEQUENCE[index],
            files=files,
            routes=routes,
            question=(
                f"Trace a request or event through {destination}: what happens "
                "along this path, and where can it fail?"
            ),
            what_it_tests="End-to-end request tracing and dependency awareness.",
            model_answer=answer,
            honest_gap_note=gap,
            follow_up=(
                f"Which step in {destination} would you inspect first to verify "
                "authentication and failure handling?"
            ),
        )
        if made is not None:
            questions.append(made)
    return questions


def _security_question(
    grounding: _Grounding,
    finding: object,
    routes: tuple[str, ...],
    difficulty: StudyDifficulty,
) -> StudyQuestion | None:
    file = str(getattr(finding, "file", "") or "")
    title = _clip(
        str(getattr(finding, "title", "") or getattr(finding, "canonical_rule_id", "")),
        120,
    ).rstrip(".")
    evidence = str(
        getattr(finding, "plain_explanation", "")
        or getattr(finding, "what_could_happen", "")
    )
    category = getattr(finding, "category", FindingCategory.QUALITY)
    prefix = f"In `{file}`, review the finding: “{title}”."
    if category is FindingCategory.SECRETS:
        question = (
            f"{prefix} How could this credential be compromised, rotated, "
            "removed from git history, and replaced with proper secret injection?"
        )
        tests = "Credential compromise, rotation, and secret-management practice."
        answer_detail = (
            "A strong answer treats the value as compromised, rotates it in "
            "the provider, removes it from git history, and injects it at "
            "runtime through a secret manager or environment variable."
        )
        follow_up = (
            "Which rotation step and history cleanup would you verify before "
            "considering the credential safe?"
        )
    elif category is FindingCategory.BAAS:
        question = (
            f"{prefix} What trust boundary does this expose, how could "
            "unauthorized access or missing RLS enforcement expose data, and "
            "where must the policy be enforced?"
        )
        tests = "Backend-as-a-service trust boundaries and row-level authorization."
        answer_detail = (
            "A strong answer names the exposed tenant boundary, proves "
            "unauthorized access is denied, and enforces RLS in the database "
            "policy rather than only in client code."
        )
        follow_up = (
            "What adversarial request would prove the RLS policy blocks another "
            "tenant's rows?"
        )
    elif category is FindingCategory.AUTH:
        question = (
            f"{prefix} What trust boundary does this expose, how could an "
            "unauthorized caller cross it, and where is authentication enforced?"
        )
        tests = "Authentication, authorization, and trust-boundary review."
        answer_detail = (
            "A strong answer identifies the exposed trust boundary, explains "
            "how an unauthorized caller could cross it, and places the "
            "enforcement at the server boundary where every request passes."
        )
        follow_up = (
            "Which request should return 401 or 403, and where would you test "
            "that rejection?"
        )
    else:
        question = (
            f"{prefix} How could dependency hijacking or slopsquatting exploit "
            "this, and what lockfile or resolver verification prevents it?"
        )
        tests = "Software-supply-chain integrity and dependency verification."
        answer_detail = (
            "A strong answer verifies the exact package name and source, "
            "rebuilds from a reviewed lockfile, and rejects unexpected resolver "
            "changes."
        )
        follow_up = (
            "What lockfile diff or package-name check would block this before "
            "installation?"
        )
    answer = f"Finding: “{title}” in {file}. {answer_detail}"
    if evidence:
        answer += f" {evidence}"
    gap = (
        "This answer relies on static scan evidence; confirm the live "
        "request path and deployment configuration."
    )
    if not routes:
        gap += " No route is connected to the finding in the graph."
    made = _question(
        grounding,
        topic=StudyTopic.SECURITY,
        difficulty=difficulty,
        files=(file,),
        routes=routes,
        question=question,
        what_it_tests=tests,
        model_answer=answer,
        honest_gap_note=gap,
        follow_up=follow_up,
    )
    return made


def _security_pool(grounding: _Grounding) -> list[StudyQuestion]:
    questions: list[StudyQuestion] = []
    seen_subjects: set[tuple[str, str]] = set()
    security_categories = {
        FindingCategory.AUTH,
        FindingCategory.BAAS,
        FindingCategory.SECRETS,
        FindingCategory.SUPPLY_CHAIN,
    }
    for finding in grounding.findings:
        if len(questions) >= 3:
            break
        if (
            finding.category not in security_categories
            or finding.file not in grounding.graph_files
        ):
            continue
        subject = (finding.category.value, finding.file)
        if subject in seen_subjects:
            continue
        seen_subjects.add(subject)
        routes = grounding.routes_for((finding.file,))
        made = _security_question(
            grounding,
            finding,
            routes,
            _DIFFICULTY_SEQUENCE[min(len(questions), 2)],
        )
        if made is not None:
            questions.append(made)
    for flow in sorted(grounding.graph.flows, key=_flow_rank):
        if len(questions) >= 3:
            break
        method = flow.method.upper()
        route = _flow_route(flow)
        if (
            not route
            or flow.guarded
            or method not in {"POST", "PUT", "PATCH", "DELETE"}
        ):
            continue
        files = _node_files(
            grounding, (flow.entry, flow.exit, *flow.steps)
        )
        if not files:
            continue
        made = _question(
            grounding,
            topic=StudyTopic.SECURITY,
            difficulty=_DIFFICULTY_SEQUENCE[len(questions)],
            files=files,
            routes=(route,),
            question=(
                f"What prevents an unauthenticated caller from invoking {route}?"
            ),
            what_it_tests="Route authorization and trust-boundary review.",
            model_answer=(
                "The graph has no guarded_by_auth edge for this mutating "
                "route, so authentication and authorization must be verified "
                "at the handler and at any upstream proxy."
            ),
            honest_gap_note=(
                "Missing graph guard edges are evidence of a gap, not proof "
                "that authentication is absent at runtime."
            ),
            follow_up="Where is the first authentication check for this route?",
        )
        if made is not None:
            questions.append(made)
    return questions


__all__ = ["_data_flow_pool", "_security_pool"]
