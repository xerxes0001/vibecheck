"""Validated provider settings for the optional semantic review layer."""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

from vibecheck.config import ConfigError, VibeCheckConfig

BASE_URL_ENV = "VIBECHECK_AI_BASE_URL"
API_KEY_ENV = "VIBECHECK_AI_API_KEY"
MODEL_ENV = "VIBECHECK_AI_MODEL"
REQUIRED_ENV = (BASE_URL_ENV, API_KEY_ENV, MODEL_ENV)


@dataclass(frozen=True, slots=True, kw_only=True)
class AISettings:
    """Connection settings for one OpenAI-compatible provider."""

    base_url: str
    api_key: str = field(repr=False)
    model: str
    timeout_seconds: float = 60.0
    max_files: int = 20

    def __post_init__(self) -> None:
        if self.base_url:
            object.__setattr__(self, "base_url", _normalize_base_url(self.base_url))
        if not isinstance(self.model, str):
            raise ConfigError(f"{MODEL_ENV} must be a string")
        object.__setattr__(self, "model", self.model.strip())
        if (
            isinstance(self.timeout_seconds, bool)
            or not isinstance(self.timeout_seconds, (int, float))
            or not math.isfinite(float(self.timeout_seconds))
            or float(self.timeout_seconds) <= 0
        ):
            raise ConfigError("AI timeout must be greater than 0")
        if (
            isinstance(self.max_files, bool)
            or not isinstance(self.max_files, int)
            or self.max_files < 0
        ):
            raise ConfigError("AI max_files must be a non-negative integer")


def _normalize_base_url(raw: str) -> str:
    text = raw.strip()
    if not text:
        raise ConfigError(f"{BASE_URL_ENV} must not be empty")
    parsed = urlsplit(text)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ConfigError(f"{BASE_URL_ENV} must use http or https")
    if not parsed.hostname or parsed.username is not None or parsed.password is not None:
        raise ConfigError(f"{BASE_URL_ENV} must be an absolute URL without credentials")
    if parsed.query or parsed.fragment:
        raise ConfigError(f"{BASE_URL_ENV} must not contain a query string or fragment")
    path = parsed.path.rstrip("/")
    return urlunsplit((parsed.scheme.lower(), parsed.netloc, path, "", ""))


def settings_from_env(
    env: Mapping[str, str],
    config: VibeCheckConfig,
) -> AISettings:
    """Load all provider settings or fail without revealing their values."""
    missing = [name for name in REQUIRED_ENV if not env.get(name, "").strip()]
    if missing:
        raise ConfigError(
            "missing AI provider setting(s): " + ", ".join(sorted(missing))
        )
    base_url = env[BASE_URL_ENV].strip()
    normalized = _normalize_base_url(base_url)
    api_key = env[API_KEY_ENV].strip()
    model = env[MODEL_ENV].strip()
    if not api_key:
        raise ConfigError(f"{API_KEY_ENV} must not be empty")
    if not model:
        raise ConfigError(f"{MODEL_ENV} must not be empty")
    return AISettings(
        base_url=normalized,
        api_key=api_key,
        model=model,
        timeout_seconds=config.ai_timeout_seconds,
        max_files=config.ai_max_files,
    )


def provider_label(settings: AISettings) -> str:
    """Return a non-secret provider label for status reporting."""
    if not settings.base_url:
        return "unconfigured"
    return urlsplit(settings.base_url).hostname or "unconfigured"


__all__ = [
    "API_KEY_ENV",
    "BASE_URL_ENV",
    "MODEL_ENV",
    "REQUIRED_ENV",
    "AISettings",
    "provider_label",
    "settings_from_env",
]
