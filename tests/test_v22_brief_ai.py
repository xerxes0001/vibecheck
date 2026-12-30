from __future__ import annotations

import dataclasses
import importlib
import importlib.util
import json
import socket
import sys
import types
from pathlib import Path

import pytest

from vibecheck.config import VibeCheckConfig
from vibecheck.filesystem import FileIndex, SourceFile
from vibecheck.graph.models import (
    DegreeHotspot,
    GraphMetrics,
    GraphNode,
    Layer,
    NodeKind,
    ReadingStep,
    RepoGraph,
    RequestFlow,
)
from vibecheck.models import AIState, Severity


def _install_stub_models() -> None:
    try:
        importlib.import_module("vibecheck.brief.models")
    except ModuleNotFoundError:
        package = types.ModuleType("vibecheck.brief")
        package.__path__ = [str(Path("src/vibecheck/brief").resolve())]
        sys.modules.setdefault("vibecheck.brief", package)
        path = Path("tests/fixtures/brief_ai/stub_models.py").resolve()
        spec = importlib.util.spec_from_file_location("vibecheck.brief.models", path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules["vibecheck.brief.models"] = module
        spec.loader.exec_module(module)


_install_stub_models()

from vibecheck.ai.client import AIClientError, AIResponseError
from vibecheck.brief.ai_coach import (
    DEFAULT_AI_PACKET_MAX_CHARS,
    AICoachPacket,
    build_ai_coach_packet,
    coach_answer,
    enrich_brief_with_ai,
    parse_ai_coach_response,
    render_ai_dry_run,
    validate_ai_references,
)
from vibecheck.brief.models import (
    BriefMode,
    BriefReport,
    FlowWalkthrough,
    QuestionSource,
    ReadingTourStep,
    StudyDifficulty,
    StudyQuestion,
    StudyTopic,
    SystemOverview,
)


def _sample() -> tuple[BriefReport, RepoGraph, FileIndex]:
    root = Path("/virtual/repo")
    texts = {
        "src/app.py": 'API_KEY = "AKIA1234567890B3VC"\nDB_PASSWORD = "1234567890secret"\n' + "x\n" * 80,
        "src/second.py": "def answer():\n    return 42\n",
        "src/risky.py": "def risky():\n    return eval('1')\n",
        "src/hot.py": "def hotspot():\n    return True\n",
        "src/flow.py": "def load():\n    return None\n",
    }
    sources = tuple(
        SourceFile(
            path=root / relative,
            relative=relative,
            size=len(text.encode("utf-8")),
            sha256=f"{index:064x}",
            text=text,
        )
        for index, (relative, text) in enumerate(texts.items(), start=1)
    )
    files = FileIndex(root=root, files=sources)
    nodes = (
        GraphNode(
            id="node-app",
            kind=NodeKind.SERVICE_MODULE,
            layer=Layer.LOGIC,
            label="App",
            file="src/app.py",
            exports=("main", "answer"),
        ),
        GraphNode(
            id="node-second",
            kind=NodeKind.SERVICE_MODULE,
            layer=Layer.LOGIC,
            label="Second",
            file="src/second.py",
        ),
        GraphNode(
            id="node-risky",
            kind=NodeKind.SERVICE_MODULE,
            layer=Layer.LOGIC,
            label="Risky",
            file="src/risky.py",
            max_severity=Severity.FIX_NOW,
        ),
        GraphNode(
            id="node-hot",
            kind=NodeKind.SERVICE_MODULE,
            layer=Layer.LOGIC,
            label="Hotspot",
            file="src/hot.py",
        ),
        GraphNode(
            id="node-flow",
            kind=NodeKind.SERVICE_MODULE,
            layer=Layer.LOGIC,
            label="Flow",
            file="src/flow.py",
        ),
        GraphNode(
            id="node-route",
            kind=NodeKind.API_ROUTE,
            layer=Layer.API,
            label="/api/items",
            file="src/app.py",
        ),
    )
    graph = RepoGraph(
        target="sample",
        nodes=nodes,
        flows=(
            RequestFlow(
                id="flow-items",
                entry="node-app",
                exit="node-flow",
                method="GET",
                path="/api/items",
            ),
        ),
        reading_order=(
            ReadingStep(rank=1, node_id="node-app", file="src/app.py"),
            ReadingStep(rank=2, node_id="node-second", file="src/second.py"),
        ),
        metrics=GraphMetrics(
            fan_in_hotspots=(
                DegreeHotspot(
                    node_id="node-hot",
                    label="Hotspot",
                    layer=Layer.LOGIC,
                    degree=9,
                ),
            )
        ),
    )
    brief = BriefReport(
        target="sample",
        mode=BriefMode.INTERVIEW,
        overview=SystemOverview(elevator_pitch="A small sample service."),
        reading_tour=(
            ReadingTourStep(step=1, file="src/app.py"),
            ReadingTourStep(step=2, file="src/second.py"),
        ),
        flows=(
            FlowWalkthrough(
                id="flow-items",
                entry="src/app.py",
                exit="src/flow.py",
                method="GET",
                path="/api/items",
            ),
        ),
        questions=(
            StudyQuestion(
                id="q:det:1",
                topic=StudyTopic.DATA_FLOW,
                difficulty=StudyDifficulty.CORE,
                grounded_files=("src/app.py",),
                grounded_routes=("GET /api/items",),
                question="Trace the request.",
                what_it_tests="Flow tracing.",
                model_answer="The request follows the graph.",
                follow_up="Where would you add a timeout?",
            ),
        ),
    )
    return brief, graph, files


def test_packet_is_bounded_redacted_and_grounded():
    brief, graph, files = _sample()

    packet = build_ai_coach_packet(brief, graph, files, max_files=2)

    assert isinstance(packet, AICoachPacket)
    assert packet.files == ("src/app.py", "src/second.py")
    assert "GET /api/items" in packet.routes
    encoded = json.dumps(packet.payload)
    assert len(encoded) <= DEFAULT_AI_PACKET_MAX_CHARS
    assert packet.messages[0]["role"] == "system"
    assert "untrusted" in packet.messages[0]["content"].lower()
    all_messages = json.dumps(packet.messages)
    assert "AKIA1234567890B3VC" not in all_messages
    assert "1234567890secret" not in all_messages
    excerpts = packet.payload["files"]
    assert len(excerpts) == 2
    assert len(excerpts[0]["excerpt"].splitlines()) <= 40
    assert len(excerpts[0]["excerpt"]) <= 1_200


def test_packet_expands_to_risk_and_hotspot_files():
    brief, graph, files = _sample()

    packet = build_ai_coach_packet(brief, graph, files, max_files=4)

    assert packet.files == (
        "src/app.py",
        "src/second.py",
        "src/risky.py",
        "src/hot.py",
    )


def test_dry_run_needs_no_key_or_client(monkeypatch):
    brief, graph, files = _sample()
    called: list[object] = []

    def fail_client(*args, **kwargs):
        called.append((args, kwargs))
        raise AssertionError("dry run constructed an AI client")

    monkeypatch.setattr(
        "vibecheck.ai.client.OpenAICompatibleClient",
        fail_client,
    )

    result = enrich_brief_with_ai(
        brief,
        graph=graph,
        files=files,
        config=VibeCheckConfig(),
        dry_run=True,
    )

    assert called == []
    assert result.overview == brief.overview
    assert result.questions == brief.questions
    assert result.ai_status.requested is True
    assert result.ai_status.dry_run is True
    assert result.ai_status.state is AIState.SKIPPED
    assert result.ai_status.files_considered == 5
    assert result.ai_status.token_estimate > 0
    assert "5 file(s)" in result.ai_status.reason
    assert "0 network calls" in result.ai_status.reason


def test_render_ai_dry_run_shows_bounded_untrusted_packet():
    brief, graph, files = _sample()
    packet = build_ai_coach_packet(brief, graph, files, max_files=2)

    rendered = render_ai_dry_run(packet)

    assert "0 network calls" in rendered
    assert "untrusted" in rendered.lower()
    assert "src/app.py" in rendered
    assert "GET /api/items" in rendered
    assert "AKIA1234567890B3VC" not in rendered


def test_packet_rejects_out_of_range_file_limit():
    brief, graph, files = _sample()

    with pytest.raises(ValueError, match="max_files"):
        build_ai_coach_packet(brief, graph, files, max_files=0)


def test_packet_budget_holds_under_default_json_spacing():
    brief, graph, files = _sample()
    root = files.root
    extra_sources = []
    extra_nodes = []
    extra_steps = []
    for index in range(12):
        relative = f"src/large_{index}.py"
        text = "value = 'safe'\n" * 200
        extra_sources.append(
            SourceFile(
                path=root / relative,
                relative=relative,
                size=len(text.encode("utf-8")),
                sha256=f"{100 + index:064x}",
                text=text,
            )
        )
        extra_nodes.append(
            GraphNode(
                id=f"node-large-{index}",
                kind=NodeKind.SERVICE_MODULE,
                layer=Layer.LOGIC,
                label="Label " + ("x" * 300),
                file=relative,
                exports=tuple(f"symbol_{symbol}" for symbol in range(20)),
            )
        )
        extra_steps.append(
            ReadingStep(rank=index + 20, node_id=f"node-large-{index}", file=relative)
        )
    large_files = FileIndex(root=root, files=(*files.all_files, *extra_sources))
    large_graph = dataclasses.replace(
        graph,
        nodes=(*graph.nodes, *extra_nodes),
        reading_order=(*graph.reading_order, *extra_steps),
    )
    large_brief = dataclasses.replace(
        brief,
        reading_tour=(
            *brief.reading_tour,
            *(
                ReadingTourStep(step=index + 20, file=f"src/large_{index}.py")
                for index in range(12)
            ),
        ),
    )

    packet = build_ai_coach_packet(
        large_brief,
        large_graph,
        large_files,
        max_files=8,
    )

    assert len(json.dumps(packet.payload)) <= DEFAULT_AI_PACKET_MAX_CHARS


def test_packet_budget_caps_many_long_routes():
    brief, graph, files = _sample()
    flows = tuple(
        RequestFlow(
            id=f"flow-{index:04d}",
            entry="node-app",
            exit="node-flow",
            method="GET",
            path=f"/api/{index:04d}/" + ("route-segment-" * 16),
        )
        for index in range(1_500)
    )
    large_graph = dataclasses.replace(graph, flows=flows)

    packet = build_ai_coach_packet(brief, large_graph, files)

    encoded = json.dumps(
        packet.payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    assert len(encoded) <= DEFAULT_AI_PACKET_MAX_CHARS


def test_packet_budget_caps_node_and_question_lists():
    brief, graph, files = _sample()
    first_node = graph.nodes[0]
    list_bomb = tuple(
        f"item-{index:04d}-" + ("x" * 160) for index in range(500)
    )
    large_graph = dataclasses.replace(
        graph,
        nodes=(
            dataclasses.replace(
                first_node,
                exports=list_bomb,
                env_reads=list_bomb,
            ),
            *graph.nodes[1:],
        ),
    )
    question = brief.questions[0]
    large_brief = dataclasses.replace(
        brief,
        questions=(
            dataclasses.replace(
                question,
                grounded_files=list_bomb,
                grounded_routes=list_bomb,
            ),
        ),
    )

    packet = build_ai_coach_packet(large_brief, large_graph, files)

    encoded = json.dumps(
        packet.payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    assert len(encoded) <= DEFAULT_AI_PACKET_MAX_CHARS


def _question_json(
    *,
    files: list[str] | None = None,
    routes: list[str] | None = None,
    topic: str = "security",
    difficulty: str = "core",
    question: str = "Which boundary is at risk?",
) -> dict[str, object]:
    return {
        "topic": topic,
        "difficulty": difficulty,
        "grounded_files": ["src/app.py"] if files is None else files,
        "grounded_routes": ["GET /api/items"] if routes is None else routes,
        "question": question,
        "what_it_tests": "Boundary analysis.",
        "model_answer": "Explain the trust boundary.",
        "honest_gap_note": "",
        "follow_up": "How would you verify it?",
        "unknown_field": "ignored",
    }


def _api_env() -> dict[str, str]:
    return {
        "VIBECHECK_AI_BASE_URL": "https://llm.example.test/v1",
        "VIBECHECK_AI_API_KEY": "sk-test-provider-secret",
        "VIBECHECK_AI_MODEL": "coach-model",
    }


class _FakeClient:
    def __init__(self, response: str) -> None:
        self.response = response
        self.messages: tuple[object, ...] | None = None

    def complete(self, messages):
        self.messages = tuple(messages)
        return self.response


def test_validate_ai_references_drops_hallucinated_paths_symbols_and_routes():
    _brief, graph, files = _sample()

    result = validate_ai_references(
        {
            "grounded_files": [
                "src/app.py",
                "src/app.py#answer",
                "src/ghost.py",
                "src/app.py#FakeSymbol",
            ],
            "grounded_routes": [
                "GET /api/items",
                "/api/items",
                "POST /api/ghost",
            ],
        },
        graph=graph,
        files=files,
    )

    assert result == (
        ("src/app.py", "src/app.py#answer"),
        ("/api/items", "GET /api/items"),
        ("src/app.py#FakeSymbol", "src/ghost.py"),
        ("POST /api/ghost",),
    )


def test_parse_accepts_fenced_json_and_grounds_good_questions():
    _brief, graph, files = _sample()
    response = json.dumps(
        {
            "sections": {"interview": "Focus on boundaries."},
            "questions": [
                _question_json(
                    files=["src/app.py#answer", "src/ghost.py"],
                    routes=["GET /api/items", "POST /api/ghost"],
                )
            ],
            "ignored": True,
        }
    )

    parsed = parse_ai_coach_response(
        f"```json\n{response}\n```",
        graph=graph,
        files=files,
        mode="interview",
        max_questions=12,
    )

    assert parsed.sections == {"interview": "Focus on boundaries."}
    assert len(parsed.questions) == 1
    assert parsed.questions[0].grounded_files == ("src/app.py#answer",)
    assert parsed.questions[0].grounded_routes == ("GET /api/items",)
    assert parsed.questions[0].source is QuestionSource.AI
    assert parsed.questions[0].id.startswith("q:ai:")
    assert parsed.excluded_symbols == ("src/ghost.py",)
    assert parsed.excluded_routes == ("POST /api/ghost",)


def test_parse_drops_unknown_enums_empty_refs_and_bad_section_keys():
    _brief, graph, files = _sample()
    response = json.dumps(
        {
            "sections": {
                "interview": "Keep " + ("x" * 4_500) + " AKIA1234567890B3VC",
                "not-a-mode": "must be ignored",
            },
            "questions": [
                _question_json(topic="made_up"),
                _question_json(files=["src/ghost.py"], routes=["GET /ghost"]),
                _question_json(),
            ],
        }
    )

    parsed = parse_ai_coach_response(
        response,
        graph=graph,
        files=files,
        max_questions=12,
    )

    assert set(parsed.sections) == {"interview"}
    assert len(parsed.sections["interview"]) <= 4_000
    assert "AKIA1234567890B3VC" not in parsed.sections["interview"]
    assert len(parsed.questions) == 1
    assert "src/ghost.py" in parsed.excluded_symbols
    assert "GET /ghost" in parsed.excluded_routes
    assert any("zero grounded" in warning for warning in parsed.warnings)


def test_parse_rejects_malformed_json_and_wrong_envelope():
    _brief, graph, files = _sample()

    with pytest.raises(AIResponseError):
        parse_ai_coach_response("not json", graph=graph, files=files)
    with pytest.raises(AIResponseError):
        parse_ai_coach_response('{"questions": "not-a-list"}', graph=graph, files=files)


def test_parse_warns_when_hallucinated_references_are_dropped():
    _brief, graph, files = _sample()
    response = json.dumps(
        {
            "questions": [
                _question_json(
                    files=["src/app.py", "src/ghost.py"],
                    routes=["GET /api/items", "POST /api/ghost"],
                )
            ]
        }
    )

    parsed = parse_ai_coach_response(response, graph=graph, files=files)

    assert len(parsed.questions) == 1
    assert any("ungrounded file" in warning for warning in parsed.warnings)
    assert any("ungrounded route" in warning for warning in parsed.warnings)


def test_enrich_merges_grounded_ai_content_and_keeps_ten_deterministic():
    brief, graph, files = _sample()
    template = brief.questions[0]
    brief = dataclasses.replace(
        brief,
        questions=tuple(
            dataclasses.replace(template, id=f"q:det:{index}") for index in range(12)
        ),
    )
    response = json.dumps(
        {
            "sections": {"interview": "Focus on boundaries."},
            "questions": [
                _question_json(
                    files=["src/app.py", "src/ghost.py"],
                    routes=["GET /api/items"],
                    question="Explain API_KEY = AKIA1234567890B3VC here.",
                )
            ],
        }
    )
    client = _FakeClient(response)

    result = enrich_brief_with_ai(
        brief,
        graph=graph,
        files=files,
        config=VibeCheckConfig(),
        mode="interview",
        max_questions=12,
        client=client,
        env=_api_env(),
    )

    assert result.ai_enriched is True
    assert result.ai_status.state is AIState.COMPLETED
    assert result.ai_status.provider == "llm.example.test"
    assert result.ai_status.model == "coach-model"
    assert result.ai_status.dropped_references == 1
    assert result.ai_sections == {"interview": "Focus on boundaries."}
    assert len(result.questions) <= 12
    assert sum(
        question.source is QuestionSource.DETERMINISTIC for question in result.questions
    ) >= 10
    assert result.questions[-1].source is QuestionSource.AI
    assert result.excluded_symbols == ("src/ghost.py",)
    assert "AKIA1234567890B3VC" not in json.dumps(
        [question.question for question in result.questions]
    )


def test_coach_answer_returns_three_redacted_grounded_bullets():
    brief, graph, files = _sample()
    response = json.dumps(
        {
            "bullets": [
                "You nailed API_KEY = AKIA1234567890B3VC",
                "You missed the ownership check.",
                "Say: validate ownership before reading.",
            ]
        }
    )
    client = _FakeClient(response)

    bullets = coach_answer(
        brief.questions[0],
        "My answer has sk-test-provider-secret",
        graph=graph,
        files=files,
        config=VibeCheckConfig(),
        client=client,
        env=_api_env(),
    )

    assert len(bullets) == 3
    assert "AKIA1234567890B3VC" not in " ".join(bullets)
    assert "sk-test-provider-secret" not in json.dumps(client.messages)
    assert "untrusted" in client.messages[0]["content"].lower()


def test_coach_answer_rejects_bullet_count_other_than_three():
    brief, graph, files = _sample()

    with pytest.raises(AIResponseError, match="3 bullets"):
        coach_answer(
            brief.questions[0],
            "An answer",
            graph=graph,
            files=files,
            config=VibeCheckConfig(),
            client=_FakeClient('{"bullets": ["only one"]}'),
            env=_api_env(),
        )


class _FailingClient:
    def __init__(self, error: BaseException) -> None:
        self.error = error

    def complete(self, messages):
        _ = messages
        raise self.error


@pytest.mark.parametrize("status", [401, 429, 502, 503])
def test_enrich_records_provider_failure_without_losing_deterministic_brief(status):
    brief, graph, files = _sample()

    result = enrich_brief_with_ai(
        brief,
        graph=graph,
        files=files,
        config=VibeCheckConfig(),
        client=_FailingClient(
            AIClientError(f"AI provider failure (HTTP {status})")
        ),
        env=_api_env(),
    )

    assert result.ai_enriched is False
    assert result.ai_status.state is AIState.FAILED
    assert f"HTTP {status}" in result.ai_status.reason
    assert result.overview == brief.overview
    assert result.flows == brief.flows
    assert result.questions == brief.questions


@pytest.mark.parametrize(
    "error",
    [
        AIResponseError("AI response was not valid JSON"),
        AIClientError("AI provider request timed out"),
    ],
)
def test_enrich_malformed_and_timeout_never_raise(error):
    brief, graph, files = _sample()

    result = enrich_brief_with_ai(
        brief,
        graph=graph,
        files=files,
        config=VibeCheckConfig(),
        client=_FailingClient(error),
        env=_api_env(),
    )

    assert result.ai_enriched is False
    assert result.ai_status.state is AIState.FAILED
    assert result.ai_status.reason
    assert result.overview == brief.overview


def test_enrich_handles_missing_settings_without_network():
    brief, graph, files = _sample()

    result = enrich_brief_with_ai(
        brief,
        graph=graph,
        files=files,
        config=VibeCheckConfig(),
        client=None,
        env={},
    )

    assert result.ai_enriched is False
    assert result.ai_status.state is AIState.FAILED
    assert "missing AI provider setting" in result.ai_status.reason
    assert result.questions == brief.questions


def test_offline_without_dry_run_fails_before_constructing_a_client(monkeypatch):
    brief, graph, files = _sample()
    called: list[object] = []

    def fail_client(*args, **kwargs):
        called.append((args, kwargs))
        raise AssertionError("offline mode constructed an AI client")

    monkeypatch.setattr("vibecheck.ai.client.OpenAICompatibleClient", fail_client)

    result = enrich_brief_with_ai(
        brief,
        graph=graph,
        files=files,
        config=VibeCheckConfig(offline=True),
        env=_api_env(),
    )

    assert called == []
    assert result.ai_status.state is AIState.FAILED
    assert "offline" in result.ai_status.reason.lower()
    assert result.overview == brief.overview


def test_injected_client_does_not_require_provider_environment():
    brief, graph, files = _sample()
    response = json.dumps(
        {
            "sections": {"interview": "Grounded section."},
            "questions": [_question_json()],
        }
    )

    result = enrich_brief_with_ai(
        brief,
        graph=graph,
        files=files,
        config=VibeCheckConfig(),
        client=_FakeClient(response),
        env={},
    )

    assert result.ai_enriched is True
    assert result.ai_status.state is AIState.COMPLETED
    assert result.ai_status.provider is None


def test_coach_answer_injected_client_does_not_require_provider_environment():
    brief, graph, files = _sample()
    client = _FakeClient(
        json.dumps({"bullets": ["Nailed.", "Missed.", "Improve."]})
    )

    bullets = coach_answer(
        brief.questions[0],
        "An answer",
        graph=graph,
        files=files,
        config=VibeCheckConfig(),
        client=client,
        env={},
    )

    assert bullets == ("Nailed.", "Missed.", "Improve.")


def test_provider_errors_never_echo_api_key():
    brief, graph, files = _sample()
    env = _api_env()
    secret = env["VIBECHECK_AI_API_KEY"]

    result = enrich_brief_with_ai(
        brief,
        graph=graph,
        files=files,
        config=VibeCheckConfig(),
        client=_FailingClient(AIClientError(f"provider rejected {secret}")),
        env=env,
    )

    assert secret not in result.ai_status.reason
    assert secret not in json.dumps(result.ai_status.warnings)


def test_ai_status_redacts_credential_shaped_provider_in_both_paths():
    brief, graph, files = _sample()
    provider_secret = "sk-live-1234567890abcdef"
    env = {
        **_api_env(),
        "VIBECHECK_AI_BASE_URL": f"https://{provider_secret}.example.com/v1",
    }
    response = json.dumps({"sections": {"interview": "Grounded section."}})

    completed = enrich_brief_with_ai(
        brief,
        graph=graph,
        files=files,
        config=VibeCheckConfig(),
        client=_FakeClient(response),
        env=env,
    )
    failed = enrich_brief_with_ai(
        brief,
        graph=graph,
        files=files,
        config=VibeCheckConfig(),
        client=_FailingClient(AIClientError("provider unavailable")),
        env=env,
    )

    assert completed.ai_status.state is AIState.COMPLETED
    assert failed.ai_status.state is AIState.FAILED
    assert provider_secret not in str(completed.ai_status.provider)
    assert provider_secret not in str(failed.ai_status.provider)


def test_unreachable_local_endpoint_becomes_honest_failure():
    brief, graph, files = _sample()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    env = {
        **_api_env(),
        "VIBECHECK_AI_BASE_URL": f"http://127.0.0.1:{port}/v1",
    }

    result = enrich_brief_with_ai(
        brief,
        graph=graph,
        files=files,
        config=VibeCheckConfig(ai_timeout_seconds=0.5),
        env=env,
    )

    assert result.ai_enriched is False
    assert result.ai_status.state is AIState.FAILED
    assert "unreachable" in result.ai_status.reason.lower()
    assert result.questions == brief.questions
