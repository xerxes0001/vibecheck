"""Small, bounded OpenAI-compatible HTTP client using only the standard library."""

from __future__ import annotations

import http.client
import json
import urllib.error
import urllib.request
from collections.abc import Mapping, Sequence
from typing import Final

from vibecheck.ai.settings import AISettings
from vibecheck.redaction import mask_secret, redact_text

DEFAULT_MAX_RESPONSE_BYTES: Final[int] = 1_048_576
_REASON_LIMIT: Final[int] = 300


class AIClientError(RuntimeError):
    """A provider request failed without exposing request secrets."""


class AIResponseError(AIClientError):
    """The provider envelope or model response did not match the contract."""


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse redirects so credentials cannot be sent to another origin."""

    def redirect_request(  # type: ignore[no-untyped-def]
        self, req, fp, code, msg, headers, newurl
    ):
        _ = req, fp, code, msg, headers, newurl
        raise AIClientError("AI provider redirects are not allowed")


def _safe_message(error: object, settings: AISettings) -> str:
    if isinstance(error, urllib.error.URLError):
        reason = error.reason
        if isinstance(reason, ConnectionRefusedError):
            text = "AI provider is unreachable (connection refused)"
        elif isinstance(reason, TimeoutError):
            text = "AI provider request timed out"
        else:
            text = f"AI provider is unreachable: {reason}"
    else:
        text = str(error)
    if settings.api_key:
        text = text.replace(settings.api_key, mask_secret(settings.api_key))
    cleaned = redact_text(text).strip()
    return (cleaned or "AI provider request failed")[:_REASON_LIMIT]


def _http_error_message(status: int) -> str:
    if status == 401:
        return "AI provider rejected the API key (HTTP 401)"
    if status == 429:
        return "AI provider rate limit exceeded (HTTP 429)"
    if status in {502, 503, 504}:
        return f"AI provider is temporarily unavailable (HTTP {status})"
    if 400 <= status < 500:
        return f"AI provider rejected the request (HTTP {status})"
    return f"AI provider returned HTTP {status}"


def _safe_content(text: str, settings: AISettings) -> str:
    if settings.api_key:
        text = text.replace(settings.api_key, mask_secret(settings.api_key))
    return redact_text(text)


class OpenAICompatibleClient:
    """Issue one bounded chat-completions request with no retries."""

    def __init__(
        self,
        settings: AISettings,
        *,
        opener: object | None = None,
        cancel_event: object | None = None,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    ) -> None:
        if (
            isinstance(max_response_bytes, bool)
            or not isinstance(max_response_bytes, int)
            or max_response_bytes <= 0
        ):
            raise ValueError("max_response_bytes must be a positive integer")
        self._settings = settings
        self._opener = opener if opener is not None else urllib.request.build_opener(
            NoRedirectHandler()
        )
        self._cancel_event = cancel_event
        self._max_response_bytes = max_response_bytes

    @property
    def endpoint(self) -> str:
        return f"{self._settings.base_url.rstrip('/')}/chat/completions"

    def _validate_messages(
        self, messages: Sequence[Mapping[str, str]]
    ) -> list[dict[str, str]]:
        if not messages:
            raise AIClientError("AI request must contain at least one message")
        cleaned: list[dict[str, str]] = []
        for message in messages:
            if not isinstance(message, Mapping):
                raise AIClientError("AI messages must be mappings")
            role = message.get("role")
            content = message.get("content")
            if not isinstance(role, str) or role not in {"system", "user", "assistant"}:
                raise AIClientError("AI message role is invalid")
            if not isinstance(content, str):
                raise AIClientError("AI message content must be text")
            cleaned.append(
                {
                    "role": role,
                    "content": _safe_content(content, self._settings),
                }
            )
        return cleaned

    def _build_request(
        self, messages: Sequence[Mapping[str, str]]
    ) -> urllib.request.Request:
        payload = {
            "model": self._settings.model,
            "messages": self._validate_messages(messages),
        }
        data = json.dumps(
            payload,
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
        return urllib.request.Request(
            self.endpoint,
            data=data,
            method="POST",
            headers={
                "Accept": "application/json",
                "Authorization": f"Bearer {self._settings.api_key}",
                "Content-Type": "application/json",
                "User-Agent": "VibeCheck/2.0",
            },
        )

    def _check_cancel(self) -> None:
        check = getattr(self._cancel_event, "is_set", None)
        if callable(check) and check():
            raise AIClientError("AI review was cancelled")

    def complete(self, messages: Sequence[Mapping[str, str]]) -> str:
        """Send *messages* and return the assistant message content."""
        self._check_cancel()
        request = self._build_request(messages)
        try:
            response = self._opener.open(  # type: ignore[attr-defined]
                request,
                timeout=self._settings.timeout_seconds,
            )
        except urllib.error.HTTPError as error:
            raise AIClientError(_http_error_message(error.code)) from None
        except TimeoutError:
            raise AIClientError(
                _safe_message("AI provider request timed out", self._settings)
            ) from None
        except AIClientError:
            raise
        except (
            urllib.error.URLError,
            OSError,
            RuntimeError,
            http.client.HTTPException,
        ) as error:
            raise AIClientError(_safe_message(error, self._settings)) from None
        try:
            status = getattr(response, "status", None)
            if status is None:
                getcode = getattr(response, "getcode", None)
                status = getcode() if callable(getcode) else 200
            if isinstance(status, int) and status >= 400:
                raise AIResponseError(_http_error_message(status))
            try:
                raw = response.read(self._max_response_bytes + 1)
            except TimeoutError:
                raise AIClientError(
                    "AI provider response timed out while reading"
                ) from None
            except (OSError, http.client.HTTPException) as error:
                raise AIClientError(_safe_message(error, self._settings)) from None
        finally:
            close = getattr(response, "close", None)
            if callable(close):
                close()
        if not isinstance(raw, bytes):
            raise AIResponseError("AI provider returned non-byte content")
        if len(raw) > self._max_response_bytes:
            raise AIResponseError("AI provider response is too large")
        try:
            envelope = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise AIResponseError("AI provider returned invalid JSON") from None
        if not isinstance(envelope, Mapping):
            raise AIResponseError("AI provider response must be an object")
        choices = envelope.get("choices")
        if not isinstance(choices, list) or not choices:
            raise AIResponseError("AI provider response has no choices")
        first = choices[0]
        if not isinstance(first, Mapping):
            raise AIResponseError("AI provider response choice is invalid")
        message = first.get("message")
        if not isinstance(message, Mapping):
            raise AIResponseError("AI provider response has no assistant message")
        content = message.get("content")
        if not isinstance(content, str):
            raise AIResponseError("AI provider response content must be text")
        return content


__all__ = [
    "DEFAULT_MAX_RESPONSE_BYTES",
    "AIClientError",
    "AIResponseError",
    "NoRedirectHandler",
    "OpenAICompatibleClient",
]
