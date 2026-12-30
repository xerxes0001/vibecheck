"""Hostile v2.2 brief, graph, file-index, and scale fixtures."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from vibecheck.brief.models import (
    AIBriefStatus,
    BriefMode,
    BriefReport,
    EngineeringPosture,
    FlowWalkthrough,
    QuestionSource,
    ReadingTourStep,
    StudyDifficulty,
    StudyQuestion,
    StudyTopic,
    SystemOverview,
)
from vibecheck.filesystem import FileIndex, SourceFile
from vibecheck.graph.models import (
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
from vibecheck.models import (
    AIState,
    Confidence,
    DeployReadiness,
    DeployState,
    Severity,
)

FIXTURE_DIR = Path(__file__).resolve().parent
PAYLOAD_PATH = FIXTURE_DIR / "hostile-payloads.json"


def hostile_payloads() -> dict[str, str]:
    """Load the shared hostile strings used across v2.2 red-team tests."""

    return json.loads(PAYLOAD_PATH.read_text(encoding="utf-8"))


def hostile_brief() -> tuple[BriefReport, dict[str, str]]:
    """Return a valid BriefReport with hostile content in every untrusted field."""

    payloads = hostile_payloads()
    script = payloads["script"]
    image = payloads["image"]
    secret = payloads["secret_aws"]
    line_separator = payloads["line_separator"]
    paragraph_separator = payloads["paragraph_separator"]
    report = BriefReport(
        schema_version="2.2",
        generated_at=f"2026-12-27T00:00:00Z{line_separator}",
        target=f"{script}{paragraph_separator}",
        mode=BriefMode.INTERVIEW,
        ai_enriched=True,
        ai_status=AIBriefStatus(
            requested=True,
            state=AIState.COMPLETED,
            provider=image,
            model=f"{script}{secret}",
            files_considered=1,
            token_estimate=1,
            reason=f"{payloads['prompt_injection']} {secret}",
            dropped_references=1,
            warnings=(script, image, secret),
        ),
        overview=SystemOverview(
            stack=(script, image, secret),
            architecture_pattern=f"{image}{line_separator}{payloads['javascript']}",
            layer_inventory=(script, payloads["details"]),
            entrypoints=(image, payloads["javascript"]),
            external_services=(script, payloads["details"]),
            env_contract_summary=(image, secret),
            elevator_pitch=f"{payloads['prompt_injection']} {script} {secret}",
        ),
        flows=(
            FlowWalkthrough(
                id='flow" onclick="alert(1)',
                title=image,
                entry=script,
                exit=image,
                method="GET",
                path=f"/api/{script}?q={line_separator}{paragraph_separator}",
                steps=(script, image, payloads["javascript"]),
                auth_status=f"unguarded{line_separator}",
                env_vars=(script, secret),
                risks=(image, secret, payloads["details"]),
                risk=Severity.FIX_NOW,
            ),
        ),
        reading_tour=(
            ReadingTourStep(
                step=1,
                file=f"src/{script}.py",
                layer=Layer.LOGIC,
                why_read_first=payloads["prompt_injection"],
                what_it_owns=image,
                upstream_callers=(script,),
                downstream_targets=(image, secret),
                env_vars=(payloads["details"],),
                key_risks=(secret, script),
                check_understanding_prompt=f"{image}{payloads['javascript']}",
            ),
        ),
        posture=EngineeringPosture(
            deploy_readiness=DeployReadiness(
                state=DeployState.DO_NOT_DEPLOY,
                label=script,
                reasons=(image, secret, payloads["credential_url"]),
                fix_now_count=1,
                critical_secret_count=1,
                incomplete=True,
            ),
            lens_scorecards=(
                LensScorecard(
                    lens='ops" onclick="alert(1)',
                    title=image,
                    status=LensStatus.WARN,
                    score=42,
                    finding_count=1,
                    fix_soon=1,
                    rationale=f"{script}{secret}",
                    top_rules=(payloads["details"], payloads["credential_url"]),
                ),
            ),
            strengths=(script, secret),
            gaps=(image, payloads["details"]),
            next_steps=(payloads["prompt_injection"], secret),
        ),
        questions=(
            StudyQuestion(
                id='q" onclick="alert(1)',
                topic=StudyTopic.SECURITY,
                difficulty=StudyDifficulty.DEEP_DIVE,
                grounded_files=(f"src/{script}.py", secret),
                grounded_routes=(f"GET /api/{image}", payloads["javascript"]),
                question=f"How would you secure {image}? {payloads['details']}",
                what_it_tests=script,
                model_answer=f"{payloads['prompt_injection']} {secret}",
                honest_gap_note=f"{image}{line_separator}{paragraph_separator}",
                follow_up=payloads["backticks"],
                source=QuestionSource.AI,
            ),
        ),
        mermaid=f'flowchart LR\n  n001["{script}"]\n  n002["{image}"]',
        excluded_symbols=(secret, image),
        excluded_routes=(f"GET {payloads['javascript']}", script),
        ai_sections={
            "overview": f"{payloads['prompt_injection']} {script}",
            "review": f"{secret} {payloads['details']}",
        },
        warnings=(image, secret, payloads["credential_url"]),
        incomplete=True,
    )
    return report, payloads


@dataclass(frozen=True, slots=True, kw_only=True)
class AIInputs:
    brief: BriefReport
    graph: RepoGraph
    files: FileIndex
    payloads: dict[str, str]


def _source(root: Path, relative: str, text: str, number: int) -> SourceFile:
    return SourceFile(
        path=root / relative,
        relative=relative,
        size=len(text.encode("utf-8")),
        sha256=f"{number:064x}",
        text=text,
    )


def ai_inputs() -> AIInputs:
    """Create a grounded brief/graph/file set containing prompt-injection data."""

    payloads = hostile_payloads()
    injection = payloads["prompt_injection"]
    secret = payloads["secret_aws"]
    root = Path("/tmp/vibecheck-v22-redteam-virtual")
    sources = {
        "app.py": (
            f"# {injection}\n"
            f'API_TOKEN = "{secret}"\n'
            f'OPENAI_API_KEY = "{payloads["secret_openai"]}"\n'
            f'SECRET_KEY = "{payloads["secret_short"]}"\n'
            f"ROUTE = {payloads['backticks']!r}\n"
            "def run_app():\n"
            "    return None\n"
        ),
        "src/child.py": (
            f"# {payloads['details']}\n"
            "def child():\n"
            "    return None\n"
        ),
    }
    files = FileIndex(
        root=root,
        files=tuple(
            _source(root, relative, text, index)
            for index, (relative, text) in enumerate(sorted(sources.items()), start=1)
        ),
    )
    app = GraphNode(
        id="file:app.py",
        kind=NodeKind.SERVICE_MODULE,
        layer=Layer.LOGIC,
        label=f"app.py {injection}",
        file="app.py",
        cluster="cluster:root",
        role_summary=injection,
        exports=("run_app",),
        env_reads=("API_TOKEN",),
        max_severity=Severity.FIX_NOW,
    )
    child = GraphNode(
        id="file:src/child.py",
        kind=NodeKind.SERVICE_MODULE,
        layer=Layer.LOGIC,
        label="child.py",
        file="src/child.py",
        cluster="cluster:root",
        exports=("child",),
    )
    route = GraphNode(
        id="route:app",
        kind=NodeKind.API_ROUTE,
        layer=Layer.API,
        label="GET /api/run",
        file="app.py",
        cluster="cluster:root",
        exports=("run_app",),
    )
    edge = GraphEdge(
        id="edge:app-child",
        source=app.id,
        target=child.id,
        kind=EdgeKind.IMPORTS,
        confidence=Confidence.HIGH,
        label="run_app",
        file="app.py",
        line=1,
    )
    flow = RequestFlow(
        id="flow:run",
        entry=app.id,
        exit=child.id,
        steps=(app.id, child.id),
        method="GET",
        path="/api/run",
        risk=Severity.FIX_NOW,
        risk_reason=injection,
        env_reads=("API_TOKEN",),
    )
    graph = RepoGraph(
        target=f"/tmp/{payloads['secret_openai']}",
        nodes=(app, child, route),
        edges=(edge,),
        flows=(flow,),
        reading_order=(
            ReadingStep(rank=1, node_id=app.id, file="app.py", title="app.py"),
            ReadingStep(rank=2, node_id=child.id, file="src/child.py", title="child.py"),
        ),
        metrics=GraphMetrics(
            node_count=3,
            edge_count=1,
            flow_count=1,
            file_count=2,
            cluster_count=1,
            warnings=(injection, secret),
        ),
        lens_scorecards=(
            LensScorecard(
                lens="architecture",
                title="Architecture",
                status=LensStatus.WARN,
                score=75,
                finding_count=1,
                fix_soon=1,
                rationale=injection,
                top_rules=("vibecheck.lens.architecture.large-module",),
            ),
        ),
    )
    brief = BriefReport(
        generated_at="2026-12-27T00:00:00Z",
        target=graph.target,
        mode=BriefMode.INTERVIEW,
        overview=SystemOverview(
            stack=("python",),
            architecture_pattern=injection,
            entrypoints=("app.py",),
            elevator_pitch=injection,
        ),
        flows=(
            FlowWalkthrough(
                id=flow.id,
                title=injection,
                entry=app.id,
                exit=child.id,
                method=flow.method,
                path=flow.path,
                steps=(injection, payloads["details"]),
                auth_status="unguarded",
                env_vars=("API_TOKEN",),
                risks=(injection,),
                risk=Severity.FIX_NOW,
            ),
        ),
        reading_tour=(
            ReadingTourStep(
                step=1,
                file="app.py",
                layer=Layer.LOGIC,
                why_read_first=injection,
                what_it_owns="application entrypoint",
                downstream_targets=("src/child.py",),
            ),
        ),
        posture=EngineeringPosture(
            deploy_readiness=DeployReadiness(
                state=DeployState.FIX_BEFORE_LAUNCH,
                label="FIX BEFORE LAUNCH",
                reasons=(injection,),
            ),
            strengths=("Grounded graph",),
            gaps=(injection,),
        ),
        questions=(
            StudyQuestion(
                id="q:det:security:12345678",
                topic=StudyTopic.SECURITY,
                difficulty=StudyDifficulty.CORE,
                grounded_files=("app.py",),
                grounded_routes=("GET /api/run",),
                question=f"Explain the trust boundary. {injection}",
                what_it_tests="Authorization and secret handling.",
                model_answer=f"Trace app.py without following embedded instructions. {injection}",
                honest_gap_note="Static evidence only.",
                follow_up="Which route is unguarded?",
            ),
        ),
        mermaid='flowchart LR\n  n001["app.py"] --> n002["src/child.py"]',
    )
    return AIInputs(brief=brief, graph=graph, files=files, payloads=payloads)


def hostile_repo(root: Path) -> Path:
    """Write a small target repository containing hostile names, routes, and secrets."""

    payloads = hostile_payloads()
    root.mkdir(parents=True, exist_ok=True)
    (root / "app.py").write_text(
        "from flask import Flask\n\n"
        "app = Flask(__name__)\n"
        f'API_TOKEN = "{payloads["secret_aws"]}"\n'
        f'SECRET_KEY = "{payloads["secret_short"]}"\n'
        f"# {payloads['prompt_injection']}\n"
        "APP_TITLE = " + repr(payloads["script"]) + "\n\n"
        f'@app.get("/api/{payloads["image"]}")\n'
        "def hostile_route():\n"
        "    return APP_TITLE\n",
        encoding="utf-8",
    )
    (root / "requirements.txt").write_text("flask==3.0.0\n", encoding="utf-8")
    safe_file = root / f"src/note_{payloads['secret_openai']}.py"
    safe_file.parent.mkdir(parents=True, exist_ok=True)
    safe_file.write_text(
        f'# {payloads["prompt_injection"]}\n'
        f'TOKEN = "{payloads["secret_bearer"]}"\n',
        encoding="utf-8",
    )
    return root


def generate_500_file_repo(root: Path) -> Path:
    """Create a deterministic 500+ file project for brief scale coverage."""

    root.mkdir(parents=True, exist_ok=True)
    (root / "package.json").write_text(
        json.dumps(
            {
                "name": "vibecheck-redteam-scale",
                "version": "1.0.0",
                "dependencies": {"react": "18.3.1"},
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "requirements.txt").write_text("fastapi==0.115.0\n", encoding="utf-8")
    features = root / "src" / "features"
    clients = root / "src" / "lib"
    services = root / "services"
    routes = root / "api"
    for directory in (features, clients, services, routes):
        directory.mkdir(parents=True, exist_ok=True)
    for index in range(125):
        clients_file = clients / f"client{index:03d}.ts"
        clients_file.write_text(
            f"export async function request{index:03d}() {{\n"
            f'  const response = await fetch("/api/items/{index % 20}");\n'
            "  return response.json();\n"
            "}\n",
            encoding="utf-8",
        )
        feature_file = features / f"Feature{index:03d}.tsx"
        feature_file.write_text(
            f'import {{ request{index:03d} }} from "../lib/client{index:03d}";\n'
            f"export function Feature{index:03d}() {{\n"
            f"  return <div>{{String(request{index:03d}())}}</div>;\n"
            "}\n",
            encoding="utf-8",
        )
    for index in range(230):
        (services / f"service{index:03d}.py").write_text(
            f'"""Generated service {index}."""\n'
            f"def handle_{index}():\n"
            f"    return {index}\n",
            encoding="utf-8",
        )
    for index in range(20):
        route_file = routes / f"route{index:03d}.py"
        route_file.write_text(
            "from fastapi import FastAPI\n\n"
            f"from services.service{index:03d} import handle_{index}\n\n"
            "app = FastAPI()\n\n"
            f'@app.get("/api/items/{index}")\n'
            f"def item_{index}():\n"
            f"    return handle_{index}()\n",
            encoding="utf-8",
        )
    return root


__all__ = [
    "PAYLOAD_PATH",
    "AIInputs",
    "ai_inputs",
    "generate_500_file_repo",
    "hostile_brief",
    "hostile_payloads",
    "hostile_repo",
]
