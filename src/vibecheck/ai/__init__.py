"""Optional, opt-in semantic review for VibeCheck.

Target files and findings are selected and redacted before any prompt is
constructed. This package uses only the Python standard library.
"""

from vibecheck.ai.client import (
    AIClientError,
    AIResponseError,
    OpenAICompatibleClient,
)
from vibecheck.ai.prompts import render_messages
from vibecheck.ai.reviewer import (
    AIReviewer,
    OpenAICompatibleReviewer,
    SemanticAIReviewer,
    create_reviewer,
    dry_run_payload,
)
from vibecheck.ai.selection import (
    SelectedFile,
    estimate_tokens,
    render_dry_run,
    select_files,
)
from vibecheck.ai.settings import AISettings, settings_from_env

__all__ = [
    "AIClientError",
    "AIResponseError",
    "AIReviewer",
    "AISettings",
    "OpenAICompatibleClient",
    "OpenAICompatibleReviewer",
    "SelectedFile",
    "SemanticAIReviewer",
    "create_reviewer",
    "dry_run_payload",
    "estimate_tokens",
    "render_dry_run",
    "render_messages",
    "select_files",
    "settings_from_env",
]
