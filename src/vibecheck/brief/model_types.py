"""Frozen BriefReport 2.2 data types and schema constants."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Final

from vibecheck.graph.models import Layer, LensScorecard
from vibecheck.models import AIState, DeployReadiness, DeployState, Severity

BRIEF_SCHEMA_VERSION: Final[str] = "2.2"
DEFAULT_MAX_QUESTIONS: Final[int] = 12
MAX_QUESTIONS: Final[int] = 30
DEFAULT_AI_MAX_FILES: Final[int] = 8
MAX_EXCLUDED_REFS: Final[int] = 50
BRIEF_MAX_FLOWS: Final[int] = 8
BRIEF_MAX_READING_STEPS: Final[int] = 8
BRIEF_WARNINGS_MAX: Final[int] = 25


class BriefMode(str, Enum):
    OVERVIEW = "overview"
    INTERVIEW = "interview"
    REVIEW = "review"


class StudyTopic(str, Enum):
    ARCHITECTURE = "architecture"
    DATA_FLOW = "data_flow"
    SECURITY = "security"
    FAILURE_MODES = "failure_modes"
    TRADEOFFS = "tradeoffs"
    OPERATIONS = "operations"


class StudyDifficulty(str, Enum):
    CORE = "core"
    DEEP_DIVE = "deep_dive"
    CURVE_BALL = "curveball"


class QuestionSource(str, Enum):
    DETERMINISTIC = "deterministic"
    AI = "ai"


@dataclass(frozen=True, slots=True, kw_only=True)
class AIBriefStatus:
    requested: bool = False
    dry_run: bool = False
    state: AIState = AIState.DISABLED
    provider: str | None = None
    model: str | None = None
    files_considered: int = 0
    token_estimate: int = 0
    reason: str = ""
    dropped_references: int = 0
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True, kw_only=True)
class SystemOverview:
    stack: tuple[str, ...] = ()
    architecture_pattern: str = ""
    layer_inventory: tuple[str, ...] = ()
    entrypoints: tuple[str, ...] = ()
    external_services: tuple[str, ...] = ()
    env_contract_summary: tuple[str, ...] = ()
    elevator_pitch: str = ""


@dataclass(frozen=True, slots=True, kw_only=True)
class FlowWalkthrough:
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
    risk: Severity | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class ReadingTourStep:
    step: int = 0
    file: str = ""
    layer: Layer = Layer.LOGIC
    why_read_first: str = ""
    what_it_owns: str = ""
    upstream_callers: tuple[str, ...] = ()
    downstream_targets: tuple[str, ...] = ()
    env_vars: tuple[str, ...] = ()
    key_risks: tuple[str, ...] = ()
    check_understanding_prompt: str = ""


def _default_readiness() -> DeployReadiness:
    return DeployReadiness(
        state=DeployState.FIX_BEFORE_LAUNCH,
        label="FIX BEFORE LAUNCH",
        reasons=("brief readiness is unknown",),
        incomplete=True,
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class EngineeringPosture:
    deploy_readiness: DeployReadiness = field(default_factory=_default_readiness)
    lens_scorecards: tuple[LensScorecard, ...] = ()
    strengths: tuple[str, ...] = ()
    gaps: tuple[str, ...] = ()
    next_steps: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True, kw_only=True)
class StudyQuestion:
    id: str = ""
    topic: StudyTopic = StudyTopic.ARCHITECTURE
    difficulty: StudyDifficulty = StudyDifficulty.CORE
    grounded_files: tuple[str, ...] = ()
    grounded_routes: tuple[str, ...] = ()
    question: str = ""
    what_it_tests: str = ""
    model_answer: str = ""
    honest_gap_note: str = ""
    follow_up: str = ""
    source: QuestionSource = QuestionSource.DETERMINISTIC


@dataclass(frozen=True, slots=True, kw_only=True)
class BriefReport:
    schema_version: str = BRIEF_SCHEMA_VERSION
    generated_at: str = ""
    target: str = ""
    mode: BriefMode = BriefMode.OVERVIEW
    ai_enriched: bool = False
    ai_status: AIBriefStatus = field(default_factory=AIBriefStatus)
    overview: SystemOverview = field(default_factory=SystemOverview)
    flows: tuple[FlowWalkthrough, ...] = ()
    reading_tour: tuple[ReadingTourStep, ...] = ()
    posture: EngineeringPosture = field(default_factory=EngineeringPosture)
    questions: tuple[StudyQuestion, ...] = ()
    mermaid: str = ""
    excluded_symbols: tuple[str, ...] = ()
    excluded_routes: tuple[str, ...] = ()
    ai_sections: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )
    warnings: tuple[str, ...] = ()
    incomplete: bool = False


__all__ = [
    "BRIEF_MAX_FLOWS",
    "BRIEF_MAX_READING_STEPS",
    "BRIEF_SCHEMA_VERSION",
    "BRIEF_WARNINGS_MAX",
    "DEFAULT_AI_MAX_FILES",
    "DEFAULT_MAX_QUESTIONS",
    "MAX_EXCLUDED_REFS",
    "MAX_QUESTIONS",
    "AIBriefStatus",
    "BriefMode",
    "BriefReport",
    "EngineeringPosture",
    "FlowWalkthrough",
    "QuestionSource",
    "ReadingTourStep",
    "StudyDifficulty",
    "StudyQuestion",
    "StudyTopic",
    "SystemOverview",
]
