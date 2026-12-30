from __future__ import annotations

import json
from pathlib import Path

import pytest

from vibecheck.ai.settings import AISettings, settings_from_env
from vibecheck.config import ConfigError, VibeCheckConfig


def test_settings_from_env_loads_explicit_values_and_config_limits():
    env = json.loads(
        Path("tests/fixtures/ai/settings.json").read_text(encoding="utf-8")
    )
    config = VibeCheckConfig(ai_timeout_seconds=12.5, ai_max_files=7)

    settings = settings_from_env(env, config)

    assert settings == AISettings(
        base_url="https://llm.example.test/v1",
        api_key="sk-test-not-a-real-credential",
        model="review-model",
        timeout_seconds=12.5,
        max_files=7,
    )


@pytest.mark.parametrize(
    "missing",
    [
        "VIBECHECK_AI_BASE_URL",
        "VIBECHECK_AI_API_KEY",
        "VIBECHECK_AI_MODEL",
    ],
)
def test_settings_from_env_requires_every_provider_setting(missing):
    env = {
        "VIBECHECK_AI_BASE_URL": "https://llm.example.test/v1",
        "VIBECHECK_AI_API_KEY": "test-key",
        "VIBECHECK_AI_MODEL": "review-model",
    }
    env.pop(missing)

    with pytest.raises(ConfigError, match=missing):
        settings_from_env(env, VibeCheckConfig())


def test_settings_repr_never_discloses_the_api_key():
    settings = AISettings(
        base_url="https://llm.example.test/v1",
        api_key="sk-super-secret",
        model="review-model",
    )

    assert "sk-super-secret" not in repr(settings)


@pytest.mark.parametrize(
    "base_url",
    [
        "file:///tmp/provider",
        "https://user:password@llm.example.test/v1",
        "not-a-url",
    ],
)
def test_settings_rejects_unsafe_or_malformed_base_urls(base_url):
    env = {
        "VIBECHECK_AI_BASE_URL": base_url,
        "VIBECHECK_AI_API_KEY": "test-key",
        "VIBECHECK_AI_MODEL": "review-model",
    }

    with pytest.raises(ConfigError, match="VIBECHECK_AI_BASE_URL"):
        settings_from_env(env, VibeCheckConfig())
