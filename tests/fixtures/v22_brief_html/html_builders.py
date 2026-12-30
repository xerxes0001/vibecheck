"""Dependency-light BriefReport-like fixtures for Wave 2C renderer tests."""

from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType


@dataclass(frozen=True, slots=True)
class FixtureAIBriefStatus:
    requested: bool = False
    dry_run: bool = False
    state: str = "disabled"
    provider: str | None = None
    model: str | None = None
    files_considered: int = 0
    token_estimate: int = 0
    reason: str = ""
    dropped_references: int = 0
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class FixtureSystemOverview:
    stack: tuple[str, ...] = ()
    architecture_pattern: str = ""
    layer_inventory: tuple[str, ...] = ()
    entrypoints: tuple[str, ...] = ()
    external_services: tuple[str, ...] = ()
    env_contract_summary: tuple[str, ...] = ()
    elevator_pitch: str = ""


@dataclass(frozen=True, slots=True)
class FixtureFlowWalkthrough:
    id: str = ""
    title: str = ""
    entry: str = ""
    exit: str = ""
    method: str = ""
    path: str = ""
    steps: tuple[str, ...] = ()
    auth_status: str = "unknown"
    env_vars: tuple[str, ...] = ()
    risks: tuple[str, ...] = ()
    risk: str | None = None


@dataclass(frozen=True, slots=True)
class FixtureReadingTourStep:
    step: int = 0
    file: str = ""
    layer: str = "logic"
    why_read_first: str = ""
    what_it_owns: str = ""
    upstream_callers: tuple[str, ...] = ()
    downstream_targets: tuple[str, ...] = ()
    env_vars: tuple[str, ...] = ()
    key_risks: tuple[str, ...] = ()
    check_understanding_prompt: str = ""


@dataclass(frozen=True, slots=True)
class FixtureDeployReadiness:
    state: str = "FIX BEFORE LAUNCH"
    label: str = "FIX BEFORE LAUNCH"
    reasons: tuple[str, ...] = ("brief readiness is unknown",)
    fix_now_count: int = 0
    fix_soon_count: int = 0
    critical_secret_count: int = 0
    incomplete: bool = False


@dataclass(frozen=True, slots=True)
class FixtureLensScorecard:
    lens: str = "architecture"
    title: str = "Architecture"
    status: str = "pass"
    score: int = 100
    finding_count: int = 0
    fix_now: int = 0
    fix_soon: int = 0
    minor: int = 0
    rationale: str = ""
    top_rules: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class FixtureEngineeringPosture:
    deploy_readiness: FixtureDeployReadiness = field(
        default_factory=FixtureDeployReadiness
    )
    lens_scorecards: tuple[FixtureLensScorecard, ...] = ()
    strengths: tuple[str, ...] = ()
    gaps: tuple[str, ...] = ()
    next_steps: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class FixtureStudyQuestion:
    id: str = "q:det:architecture:deadbeef"
    topic: str = "architecture"
    difficulty: str = "core"
    grounded_files: tuple[str, ...] = ("src/app.py",)
    grounded_routes: tuple[str, ...] = ()
    question: str = "How is the app structured?"
    what_it_tests: str = "Layer ownership"
    model_answer: str = "The app is split into handlers and services."
    honest_gap_note: str = ""
    follow_up: str = "Which module would you change first?"
    source: str = "deterministic"


@dataclass(frozen=True, slots=True)
class FixtureBriefReport:
    schema_version: str = "2.2"
    generated_at: str = "2026-12-27T00:00:00Z"
    target: str = "messy-app"
    mode: str = "overview"
    ai_enriched: bool = False
    ai_status: FixtureAIBriefStatus = field(default_factory=FixtureAIBriefStatus)
    overview: FixtureSystemOverview = field(default_factory=FixtureSystemOverview)
    flows: tuple[FixtureFlowWalkthrough, ...] = ()
    reading_tour: tuple[FixtureReadingTourStep, ...] = ()
    posture: FixtureEngineeringPosture = field(default_factory=FixtureEngineeringPosture)
    questions: tuple[FixtureStudyQuestion, ...] = ()
    mermaid: str = ""
    excluded_symbols: tuple[str, ...] = ()
    excluded_routes: tuple[str, ...] = ()
    ai_sections: dict[str, str] = field(
        default_factory=lambda: dict(MappingProxyType({}))
    )
    warnings: tuple[str, ...] = ()
    incomplete: bool = False


def sample_brief() -> FixtureBriefReport:
    return FixtureBriefReport(
        mode="interview",
        overview=FixtureSystemOverview(
            stack=("python", "flask"),
            architecture_pattern="Layered service",
            layer_inventory=("client: 1", "api: 2", "logic: 1"),
            entrypoints=("app.py",),
            external_services=("stripe",),
            env_contract_summary=("DATABASE_URL: read in 1 file(s)",),
            elevator_pitch=(
                "This repository exposes a small Flask API backed by one service module. "
                "It calls Stripe and reads configuration from the environment."
            ),
        ),
        flows=(
            FixtureFlowWalkthrough(
                id="flow:1",
                title="Create payment",
                entry="app.py",
                exit="src/payments.py",
                method="POST",
                path="/api/pay",
                steps=("A request enters app.py.", "The route calls src/payments.py."),
                auth_status="unguarded",
                env_vars=("STRIPE_KEY",),
                risks=("Mutating route has no auth check.",),
                risk="fix_now",
            ),
        ),
        reading_tour=(
            FixtureReadingTourStep(
                step=1,
                file="app.py",
                layer="api",
                why_read_first="It defines the HTTP boundary.",
                what_it_owns="Flask routes and request validation.",
                upstream_callers=("client",),
                downstream_targets=("src/payments.py",),
                env_vars=("DATABASE_URL",),
                key_risks=("Public route",),
                check_understanding_prompt="Where is authentication enforced?",
            ),
            FixtureReadingTourStep(
                step=2,
                file="src/payments.py",
                layer="logic",
                why_read_first="It contains the payment flow.",
                what_it_owns="External payment calls.",
                upstream_callers=("app.py",),
                downstream_targets=("stripe",),
                env_vars=("STRIPE_KEY",),
                key_risks=("Missing timeout",),
                check_understanding_prompt="What happens if Stripe is slow?",
            ),
        ),
        posture=FixtureEngineeringPosture(
            deploy_readiness=FixtureDeployReadiness(
                state="FIX BEFORE LAUNCH",
                label="FIX BEFORE LAUNCH",
                reasons=("1 fix-now finding",),
                fix_now_count=1,
            ),
            lens_scorecards=(
                FixtureLensScorecard(
                    lens="architecture",
                    title="Architecture",
                    status="pass",
                    score=100,
                ),
                FixtureLensScorecard(
                    lens="ops",
                    title="Operations",
                    status="warn",
                    score=72,
                    finding_count=2,
                    top_rules=("vibecheck.lens.ops.healthcheck",),
                ),
                FixtureLensScorecard(
                    lens="boundaries",
                    title="Boundaries",
                    status="needs_work",
                    score=45,
                    finding_count=3,
                ),
                FixtureLensScorecard(
                    lens="reliability",
                    title="Reliability",
                    status="warn",
                    score=68,
                    finding_count=1,
                ),
            ),
            strengths=("No dependency cycles",),
            gaps=("Public mutating route has no authentication",),
            next_steps=("Add authentication to POST /api/pay",),
        ),
        questions=(
            FixtureStudyQuestion(
                id="q:det:data_flow:11111111",
                topic="data_flow",
                difficulty="core",
                grounded_files=("app.py", "src/payments.py"),
                grounded_routes=("POST /api/pay",),
                question="Trace a payment from request to Stripe.",
                what_it_tests="Request flow ownership",
                model_answer="app.py routes to src/payments.py, which calls Stripe.",
                honest_gap_note="No timeout is visible in the graph.",
                follow_up="Where would you add a timeout?",
            ),
        ),
        mermaid="flowchart LR\n  n001[\"app.py\"] --> n002[\"src/payments.py\"]",
        ai_enriched=True,
        ai_status=FixtureAIBriefStatus(
            requested=True,
            state="completed",
            provider="OpenAI-compatible",
            model="demo-model",
            files_considered=2,
            token_estimate=300,
        ),
        ai_sections={"overview": "AI summary of the application."},
        warnings=("Graph extraction was partial.",),
    )


def hostile_brief() -> FixtureBriefReport:
    payload = "</script><script>alert(1)</script>"
    image = "<img src=x onerror=alert(1)>"
    return FixtureBriefReport(
        target=payload,
        overview=FixtureSystemOverview(
            stack=(payload,),
            architecture_pattern=image,
            elevator_pitch=f"Secret AKIA1234567890B3VC. {payload}",
        ),
        flows=(
            FixtureFlowWalkthrough(
                id='ff" onclick="alert(1)',
                title=image,
                method="GET",
                path="/x\u2028?q=" + payload,
                steps=(payload, image),
                risks=("leaked AKIA1234567890B3VC",),
                risk="minor",
            ),
        ),
        reading_tour=(
            FixtureReadingTourStep(
                step=1,
                file="src/x.py",
                why_read_first=payload,
                what_it_owns=image,
                check_understanding_prompt=payload,
            ),
        ),
        posture=FixtureEngineeringPosture(
            deploy_readiness=FixtureDeployReadiness(
                label=payload,
                reasons=(image,),
            ),
            lens_scorecards=(
                FixtureLensScorecard(
                    lens="architecture",
                    title=image,
                    status="pass",
                    score=100,
                    rationale=payload,
                ),
            ),
            gaps=(payload,),
            next_steps=("Use key AKIA1234567890B3VC",),
        ),
        questions=(
            FixtureStudyQuestion(
                id='q" onclick="x',
                question=image,
                what_it_tests=payload,
                model_answer="Token sk-1234567890abcdef1234567890abcdef",
                honest_gap_note=image,
                follow_up=payload,
            ),
        ),
        mermaid='flowchart LR\n  n001["</script><script>alert(1)</script>"]',
        warnings=(image,),
    )
