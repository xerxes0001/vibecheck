from __future__ import annotations

import json
import socket
import urllib.error
import urllib.request
from email.message import Message

import pytest

from vibecheck.ai.client import (
    AIClientError,
    AIResponseError,
    NoRedirectHandler,
    OpenAICompatibleClient,
)
from vibecheck.ai.settings import AISettings


class _FakeResponse:
    def __init__(self, body: bytes, *, status: int = 200) -> None:
        self.body = body
        self.status = status
        self.closed = False

    def read(self, amount: int = -1) -> bytes:
        return self.body if amount < 0 else self.body[:amount]

    def close(self) -> None:
        self.closed = True


class _RecordingOpener:
    def __init__(self, response: _FakeResponse) -> None:
        self.response = response
        self.request = None
        self.timeout = None

    def open(self, request, timeout=None):
        self.request = request
        self.timeout = timeout
        return self.response


def _settings() -> AISettings:
    return AISettings(
        base_url="https://llm.example.test/v1/",
        api_key="sk-provider-secret-123456",
        model="review-model",
        timeout_seconds=7.5,
    )


def test_client_posts_exact_openai_compatible_request_without_prompt_secrets():
    content = '{"findings": []}'
    response = _FakeResponse(
        json.dumps(
            {"choices": [{"message": {"role": "assistant", "content": content}}]}
        ).encode("utf-8")
    )
    opener = _RecordingOpener(response)
    client = OpenAICompatibleClient(_settings(), opener=opener)
    messages = [{"role": "user", "content": "redacted target data only"}]

    result = client.complete(messages)

    assert result == content
    assert opener.request.full_url == "https://llm.example.test/v1/chat/completions"
    assert opener.request.get_method() == "POST"
    assert opener.timeout == 7.5
    assert opener.request.get_header("Authorization") == "Bearer sk-provider-secret-123456"
    assert opener.request.get_header("Content-type") == "application/json"
    payload = json.loads(opener.request.data.decode("utf-8"))
    assert payload == {"model": "review-model", "messages": messages}
    assert "sk-provider-secret-123456" not in opener.request.data.decode("utf-8")
    assert response.closed is True


def test_client_rejects_redirects_without_leaking_credentials():
    handler = NoRedirectHandler()
    request = OpenAICompatibleClient(_settings())._build_request([{"role": "user", "content": "x"}])

    with pytest.raises(AIClientError, match="redirect") as caught:
        handler.redirect_request(
            request,
            _FakeResponse(b"", status=302),
            302,
            "Found",
            Message(),
            "https://attacker.example/steal",
        )

    assert "sk-provider-secret" not in str(caught.value)


def test_client_bounds_response_size_and_redacts_transport_errors():
    response = _FakeResponse(b"x" * 2048)
    client = OpenAICompatibleClient(
        _settings(),
        opener=_RecordingOpener(response),
        max_response_bytes=1024,
    )

    with pytest.raises(AIResponseError, match="too large") as caught:
        client.complete([{"role": "user", "content": "x"}])

    assert "sk-provider-secret" not in str(caught.value)


def test_client_timeout_becomes_redacted_failure():
    class TimeoutOpener:
        def open(self, request, timeout=None):
            raise TimeoutError(f"timed out using {_settings().api_key}")

    client = OpenAICompatibleClient(_settings(), opener=TimeoutOpener())

    with pytest.raises(AIClientError, match="timed out") as caught:
        client.complete([{"role": "user", "content": "x"}])

    assert "sk-provider-secret" not in str(caught.value)


@pytest.mark.parametrize(
    "body",
    [
        b"not json",
        b'{"choices": []}',
        b'{"choices": [{"message": {"content": 42}}]}',
    ],
)
def test_client_rejects_malformed_provider_envelopes(body):
    client = OpenAICompatibleClient(
        _settings(),
        opener=_RecordingOpener(_FakeResponse(body)),
    )

    with pytest.raises(AIResponseError):
        client.complete([{"role": "user", "content": "x"}])


def test_client_checks_cancellation_before_network(monkeypatch):
    class Cancel:
        def is_set(self):
            return True

    opener = _RecordingOpener(_FakeResponse(b"{}"))
    client = OpenAICompatibleClient(_settings(), opener=opener, cancel_event=Cancel())

    with pytest.raises(AIClientError, match="cancelled"):
        client.complete([{"role": "user", "content": "x"}])

    assert opener.request is None


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (401, "api key"),
        (429, "rate limit"),
        (502, "temporarily unavailable"),
        (503, "temporarily unavailable"),
    ],
)
def test_client_maps_provider_http_failures_to_plain_english(status, expected):
    class HTTPErrorOpener:
        def open(self, request, timeout=None):
            raise urllib.error.HTTPError(
                request.full_url,
                status,
                f"provider error with {_settings().api_key}",
                Message(),
                None,
            )

    client = OpenAICompatibleClient(_settings(), opener=HTTPErrorOpener())

    with pytest.raises(AIClientError) as caught:
        client.complete([{"role": "user", "content": "x"}])

    reason = str(caught.value)
    assert expected in reason.lower()
    assert f"HTTP {status}" in reason
    assert _settings().api_key not in reason


def test_client_timeout_while_reading_slow_stream_is_bounded():
    class SlowStreamResponse(_FakeResponse):
        def read(self, amount: int = -1) -> bytes:
            raise TimeoutError(f"read timed out with {_settings().api_key}")

    client = OpenAICompatibleClient(
        _settings(),
        opener=_RecordingOpener(SlowStreamResponse(b"")),
    )

    with pytest.raises(AIClientError, match="timed out") as caught:
        client.complete([{"role": "user", "content": "x"}])

    assert _settings().api_key not in str(caught.value)


def test_client_reports_unreachable_local_endpoint_without_secret():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    settings = AISettings(
        base_url=f"http://127.0.0.1:{port}/v1",
        api_key="sk-local-endpoint-secret-123456",
        model="local-model",
        timeout_seconds=1.0,
    )
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        NoRedirectHandler(),
    )
    client = OpenAICompatibleClient(settings, opener=opener)

    with pytest.raises(AIClientError, match="unreachable") as caught:
        client.complete([{"role": "user", "content": "x"}])

    assert settings.api_key not in str(caught.value)
