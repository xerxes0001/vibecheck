"""Operations question synthesis for deterministic briefs."""

from __future__ import annotations

import re
from collections.abc import Iterable

from vibecheck.brief._question_common import (
    _clip,
    _Grounding,
    _question,
)
from vibecheck.brief.models import (
    StudyDifficulty,
    StudyQuestion,
    StudyTopic,
)
from vibecheck.graph.models import NodeKind
from vibecheck.models import Severity

_ENV_FILE = re.compile(r"(?<![\w/])(\.env(?:\.[A-Za-z0-9_-]+)?)\b")
_OPERATIONAL_NAMES = frozenset(
    {
        ".dockerignore",
        ".env.example",
        ".env.sample",
        ".env.template",
        ".gitignore",
        "bun.lock",
        "bun.lockb",
        "docker-compose.yaml",
        "docker-compose.yml",
        "dockerfile",
        "package-lock.json",
        "package.json",
        "pipfile",
        "pipfile.lock",
        "pnpm-lock.yaml",
        "poetry.lock",
        "procfile",
        "pyproject.toml",
        "requirements.txt",
        "uv.lock",
        "yarn.lock",
    }
)


def _is_operational_file(grounding: _Grounding, file: str) -> bool:
    name = file.replace("\\", "/").rsplit("/", 1)[-1].casefold()
    return (
        file in grounding.graph_files
        or name in _OPERATIONAL_NAMES
        or name.startswith(".env")
    )


def _operation_files(grounding: _Grounding) -> tuple[str, ...]:
    configured = [
        node.file
        for node in grounding.graph.nodes
        if node.file
        and (
            node.layer.value == "infra"
            or node.kind is NodeKind.INFRA_CONFIG
            or node.file.rsplit("/", 1)[-1]
            in {
                "Dockerfile",
                "docker-compose.yml",
                "docker-compose.yaml",
                "package.json",
                "pyproject.toml",
                "requirements.txt",
            }
        )
    ]
    files = grounding.files(configured)
    if files:
        return files
    return grounding.files(node.file for node in grounding.graph.nodes)


def _operation_finding_files(
    grounding: _Grounding,
    findings: Iterable[object],
) -> tuple[str, ...]:
    values: set[str] = set()
    for finding in findings:
        file = getattr(finding, "file", None)
        if file and _is_operational_file(grounding, str(file)):
            values.add(str(file))
    return tuple(sorted(values))


def _readiness_files(grounding: _Grounding) -> tuple[str, ...]:
    severe = [
        finding
        for finding in grounding.findings
        if finding.severity is Severity.FIX_NOW
    ]
    selected = severe or list(grounding.findings)
    values = set(_operation_finding_files(grounding, selected))
    values.update(
        file
        for file in grounding.scan_report.profile.package_files
        if file in grounding.graph_files
    )
    if not values:
        values.update(_operation_files(grounding))
    return tuple(sorted(values))


def _environment_files(grounding: _Grounding) -> tuple[str, ...]:
    values: set[str] = set()
    for finding in grounding.findings:
        haystack = (
            f"{finding.canonical_rule_id} {finding.title} "
            f"{finding.plain_explanation} {finding.what_could_happen} "
            f"{finding.fix_prompt}"
        ).lower()
        if "env" not in haystack:
            continue
        if finding.file and _is_operational_file(grounding, finding.file):
            values.add(finding.file)
        finding_text = (
            f"{finding.title} {finding.plain_explanation} {finding.fix_prompt}"
        )
        values.update(
            match.group(1)
            for match in _ENV_FILE.finditer(finding_text)
            if match.group(1) != ".env"
        )
    values.update(
        node.file
        for node in grounding.graph.nodes
        if node.file and node.env_reads
    )
    if not values:
        values.update(_operation_files(grounding))
    return tuple(sorted(values))


def _operations_pool(grounding: _Grounding) -> list[StudyQuestion]:
    files = _operation_files(grounding)
    if not files:
        return []
    readiness = grounding.scan_report.readiness
    readiness_files = _readiness_files(grounding)
    label = _clip(readiness.label or readiness.state.value, 120)
    routes = grounding.routes_for((*files, *readiness_files))
    questions: list[StudyQuestion] = []
    made = _question(
        grounding,
        topic=StudyTopic.OPERATIONS,
        difficulty=StudyDifficulty.CORE,
        files=readiness_files,
        extra_files=readiness_files,
        routes=routes,
        question=(
            f"What has to change before this project can move from {label} "
            "to READY TO SHIP?"
        ),
        what_it_tests="Deployment readiness and operational risk prioritization.",
        model_answer=(
            f"The merged readiness state is {label}. "
            + (
                "The graph reports these reasons: "
                + "; ".join(readiness.reasons)
                + "."
                if readiness.reasons
                else "No readiness reasons were supplied."
            )
        ),
        honest_gap_note=(
            "Readiness is a static scan summary and does not verify a live "
            "deployment or production configuration."
        ),
        follow_up="Which readiness reason would you close first, and how would you verify it?",
    )
    if made is not None:
        questions.append(made)

    env_files = _environment_files(grounding)
    made = _question(
        grounding,
        topic=StudyTopic.OPERATIONS,
        difficulty=StudyDifficulty.DEEP_DIVE,
        files=env_files,
        extra_files=env_files,
        routes=grounding.routes_for(env_files),
        question=(
            "Which environment contract, health check, or deployment "
            "setting is still missing from the graph?"
        ),
        what_it_tests="Configuration contract and operational completeness.",
        model_answer=(
            "A complete operational answer names required environment "
            "variables without values, a startup health check, and a "
            "reproducible install or deploy command grounded in "
            + ", ".join(env_files[:4])
            + "."
        ),
        honest_gap_note=(
            "The graph records names and topology only; it cannot prove "
            "that a setting is configured correctly in production."
        ),
        follow_up="How would you verify a fresh deployment from an empty environment?",
    )
    if made is not None:
        questions.append(made)

    debug_findings = [
        finding
        for finding in grounding.findings
        if finding.file in grounding.graph_files
        and "debug-enabled" in finding.canonical_rule_id
    ]
    if debug_findings and len(questions) < 3:
        finding = debug_findings[0]
        title = _clip(
            finding.title or finding.canonical_rule_id,
            120,
        ).rstrip(".")
        made = _question(
            grounding,
            topic=StudyTopic.OPERATIONS,
            difficulty=StudyDifficulty.CURVE_BALL,
            files=(finding.file,),
            routes=grounding.routes_for((finding.file,)),
            question=(
                f"In `{finding.file}`, a finding reports: “{title}”. How would "
                "you verify debug mode is disabled in production?"
            ),
            what_it_tests="Production configuration and debug-surface control.",
            model_answer=(
                f"The finding indicates debug mode is enabled in {finding.file}. "
                "A strong answer drives the flag from a production-safe "
                "environment setting, verifies the default is off, and tests "
                "that detailed error pages and debug consoles are unavailable."
            ),
            honest_gap_note=(
                "The static finding proves the source default, not the runtime "
                "value in every deployed environment."
            ),
            follow_up=(
                "Which environment check would block a release if debug mode "
                "remained enabled?"
            ),
        )
        if made is not None:
            questions.append(made)

    ops_findings = [
        finding
        for finding in grounding.findings
        if finding.file in grounding.graph_files
        and (
            finding.canonical_rule_id.startswith("vibecheck.lens.ops.")
            or "deploy" in finding.canonical_rule_id.lower()
        )
    ]
    if ops_findings and len(questions) < 3:
        finding = ops_findings[0]
        made = _question(
            grounding,
            topic=StudyTopic.OPERATIONS,
            difficulty=StudyDifficulty.DEEP_DIVE,
            files=(finding.file,),
            routes=grounding.routes_for((finding.file,)),
            question=(
                f"How would you make deployment reproducible around "
                f"{finding.file}?"
            ),
            what_it_tests="Deployment configuration and repeatable-release hygiene.",
            model_answer=(
                f"Finding: “{finding.title or finding.canonical_rule_id}”. "
                "A good answer makes installation deterministic, documents "
                "required configuration, and adds a verification step to CI."
            ),
            honest_gap_note=(
                "The graph does not include actual CI logs or deployed environment state."
            ),
            follow_up="Which check should block the release until the issue is fixed?",
        )
        if made is not None:
            questions.append(made)
    return questions
__all__ = ["_operations_pool"]
