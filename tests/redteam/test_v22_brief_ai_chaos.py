"""Malformed/provider-failure chaos coverage for the optional v2.2 coach."""

from __future__ import annotations

import sys
import urllib.error
from pathlib import Path

import pytest

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "fixtures" / "redteam" / "v22"),
)

from builders import ai_inputs

from vibecheck.ai.client import AIClientError, OpenAICompatibleClient
from vibecheck.ai.settings import AISettings
from vibecheck.brief.ai_coach import enrich_brief_with_ai
from vibecheck.config import VibeCheckConfig
from vibecheck.models import AIState


def _inputs():
    return ai_inputs()


class _FakeProvider:
    def __init__(self, response: str = "", error: Exception | None = None) -> None:
        self.response = response
        self.error = error
        self.calls = 0

    def complete(self, messages):
        assert messages[0]["role"] == "system"
        self.calls += 1
        if self.error is not None:
            raise self.error
        return self.response


@pytest.mark.parametrize(
    "response",
    [
        "not json",
        '```json\n{"questions": [}\n```',
        '```json\n[]\n```',
        '{"questions": "not-an-array"}',
        '{"sections": [], "questions": []}',
    ],
)
def test_malformed_coach_response_keeps_deterministic_brief(
    response: str,
) -> None:
    inputs = _inputs()
    provider = _FakeProvider(response=response)

    result = enrich_brief_with_ai(
        inputs.brief,
        graph=inputs.graph,
        files=inputs.files,
        config=VibeCheckConfig(),
        client=provider,
        max_questions=10,
    )

    assert provider.calls == 1
    assert result.ai_status.state is AIState.FAILED
    assert result.ai_enriched is False
    assert result.questions == inputs.brief.questions
    assert result.overview == inputs.brief.overview
    assert inputs.payloads["secret_aws"] not in result.ai_status.reason


def test_provider_failure_reason_redacts_echoed_api_key() -> None:
    inputs = _inputs()
    secret = inputs.payloads["secret_aws"]
    provider = _FakeProvider(
        error=AIClientError(f"HTTP 429 echoed {secret} in the provider error")
    )
    env = {
        "VIBECHECK_AI_BASE_URL": "https://example.invalid/v1",
        "VIBECHECK_AI_API_KEY": secret,
        "VIBECHECK_AI_MODEL": "test-model",
    }

    result = enrich_brief_with_ai(
        inputs.brief,
        graph=inputs.graph,
        files=inputs.files,
        config=VibeCheckConfig(),
        client=provider,
        env=env,
    )

    assert result.ai_status.state is AIState.FAILED
    assert "HTTP 429" in result.ai_status.reason
    assert secret not in result.ai_status.reason
    assert secret not in "\n".join(result.warnings)
    assert result.ai_enriched is False


@pytest.mark.parametrize(
    ("exception", "expected"),
    [
        (
            urllib.error.HTTPError(
                "https://example.invalid/v1/chat/completions",
                401,
                "Unauthorized",
                hdrs=None,
                fp=None,
            ),
            "HTTP 401",
        ),
        (
            urllib.error.HTTPError(
                "https://example.invalid/v1/chat/completions",
                429,
                "Too Many Requests",
                hdrs=None,
                fp=None,
            ),
            "HTTP 429",
        ),
        (
            urllib.error.HTTPError(
                "https://example.invalid/v1/chat/completions",
                502,
                "Bad Gateway",
                hdrs=None,
                fp=None,
            ),
            "HTTP 502",
        ),
        (
            urllib.error.HTTPError(
                "https://example.invalid/v1/chat/completions",
                503,
                "Service Unavailable",
                hdrs=None,
                fp=None,
            ),
            "HTTP 503",
        ),
        (TimeoutError(), "timed out"),
        (urllib.error.URLError(ConnectionRefusedError()), "unreachable"),
    ],
)
def test_client_maps_transport_failures_without_leaking_keys(
    exception: Exception, expected: str
) -> None:
    secret = "sk-live-secret-do-not-echo-1234567890"
    settings = AISettings(
        base_url="https://example.invalid/v1",
        api_key=secret,
        model="test-model",
        timeout_seconds=1.0,
    )

    class Opener:
        def open(self, request, timeout):
            del request, timeout
            raise exception

    client = OpenAICompatibleClient(settings, opener=Opener())

    with pytest.raises(AIClientError) as raised:
        client.complete([{"role": "user", "content": "hello"}])

    assert expected in str(raised.value)
    assert secret not in str(raised.value)
