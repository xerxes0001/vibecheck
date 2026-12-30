"""Schema-validated semantic review that never weakens static scan policy."""

from __future__ import annotations

import os
from collections.abc import Mapping, Sequence
from typing import Protocol

from vibecheck.ai._review_findings import _candidate_finding
from vibecheck.ai._review_parse import (
    _REASON_LIMIT,
    _extract_candidates,
    _redact_reason,
)
from vibecheck.ai.client import OpenAICompatibleClient
from vibecheck.ai.prompts import render_messages
from vibecheck.ai.selection import (
    SelectedFile,
    estimate_tokens,
    render_dry_run,
    select_files,
)
from vibecheck.ai.settings import (
    AISettings,
    provider_label,
    settings_from_env,
)
from vibecheck.config import VibeCheckConfig
from vibecheck.filesystem import FileIndex
from vibecheck.models import (
    AIScanStatus,
    AIState,
    Finding,
    ScanReport,
    model_to_dict,
)
from vibecheck.redaction import redact_text


class AIReviewer(Protocol):
    def review(
        self,
        report: ScanReport,
        files: FileIndex,
        *,
        dry_run: bool,
    ) -> tuple[list[Finding], AIScanStatus]: ...














class OpenAICompatibleReviewer:
    """Review selected files with a validated, replaceable provider client."""

    def __init__(
        self,
        settings: AISettings | None = None,
        *,
        client: object | None = None,
        config: VibeCheckConfig | None = None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self._settings = settings
        self._client = client
        self._config = config or VibeCheckConfig()
        self._env = env

    def _display_settings(self, max_files: int) -> AISettings:
        if self._settings is not None:
            return self._settings
        return AISettings(
            base_url="",
            api_key="",
            model="",
            timeout_seconds=self._config.ai_timeout_seconds,
            max_files=max_files,
        )

    def _network_settings(self) -> AISettings:
        if self._settings is not None:
            return self._settings
        environment = os.environ if self._env is None else self._env
        return settings_from_env(environment, self._config)

    def _status(
        self,
        *,
        dry_run: bool,
        state: AIState,
        settings: AISettings | None,
        files_considered: int,
        token_estimate: int,
        reason: str,
        preserve_reason: bool = False,
    ) -> AIScanStatus:
        return AIScanStatus(
            requested=True,
            dry_run=dry_run,
            status=state,
            provider=(
                redact_text(provider_label(settings)) if settings is not None else None
            ),
            model=(
                redact_text(settings.model)
                if settings is not None and settings.model
                else None
            ),
            files_considered=files_considered,
            token_estimate=token_estimate,
            reason=_redact_reason(
                reason,
                settings,
                limit=None if preserve_reason else _REASON_LIMIT,
            ),
        )

    def review(
        self,
        report: ScanReport,
        files: FileIndex,
        *,
        dry_run: bool,
    ) -> tuple[list[Finding], AIScanStatus]:
        """Return validated AI findings and a truthful review status."""
        max_files = (
            self._settings.max_files
            if self._settings is not None
            else self._config.ai_max_files
        )
        selected = select_files(report, files, max_files)
        prompt_settings = self._display_settings(max_files)
        messages = render_messages(prompt_settings, selected)
        token_estimate = sum(
            estimate_tokens(str(message.get("content", ""))) for message in messages
        )
        files_considered = len(selected)

        if dry_run:
            reason = render_dry_run(selected, token_estimate=token_estimate)
            return [], self._status(
                dry_run=True,
                state=AIState.SKIPPED,
                settings=self._settings,
                files_considered=files_considered,
                token_estimate=token_estimate,
                reason=reason,
                preserve_reason=True,
            )
        if self._config.offline:
            return [], self._status(
                dry_run=False,
                state=AIState.FAILED,
                settings=self._settings,
                files_considered=files_considered,
                token_estimate=token_estimate,
                reason="AI review cannot run in offline mode",
            )
        if not selected:
            return [], self._status(
                dry_run=False,
                state=AIState.SKIPPED,
                settings=self._settings,
                files_considered=0,
                token_estimate=0,
                reason="no actionable files selected for AI review",
            )

        settings = self._settings
        try:
            settings = self._network_settings()
            client = self._client or OpenAICompatibleClient(
                settings,
                cancel_event=files.cancel_event,
            )
            response = client.complete(messages)  # type: ignore[attr-defined]
            raw_candidates = _extract_candidates(response)
        except Exception as error:  # noqa: BLE001 - optional AI must never break a scan
            reason = _redact_reason(error, settings)
            return [], self._status(
                dry_run=False,
                state=AIState.FAILED,
                settings=settings,
                files_considered=files_considered,
                token_estimate=token_estimate,
                reason=reason,
            )

        findings: list[Finding] = []
        rejected = 0
        for candidate in raw_candidates:
            finding = _candidate_finding(
                candidate,
                selected=selected,
                files=files,
            )
            if finding is None:
                rejected += 1
            else:
                findings.append(finding)
        findings.sort(
            key=lambda item: (
                item.severity.value,
                item.file or "",
                item.line or 0,
                item.canonical_rule_id,
            )
        )
        if rejected or not raw_candidates:
            reason = (
                f"{len(findings)} of {len(raw_candidates)} candidate(s) accepted; "
                f"{rejected} rejected"
                if raw_candidates
                else "AI provider returned no findings"
            )
        else:
            reason = f"{len(findings)} AI finding(s) accepted"
        return findings, self._status(
            dry_run=False,
            state=AIState.COMPLETED,
            settings=settings,
            files_considered=files_considered,
            token_estimate=token_estimate,
            reason=reason,
        )


SemanticAIReviewer = OpenAICompatibleReviewer


def dry_run_payload(
    status: AIScanStatus,
    selected: Sequence[SelectedFile] = (),
) -> dict[str, object]:
    """Serialize exact dry-run metadata for CLI and MCP consumers."""
    items = tuple(selected)
    return {
        "network_calls": 0,
        "file_count": len(items),
        "total_token_estimate": status.token_estimate,
        "files": [item.as_dict() for item in items],
        "status": model_to_dict(status),
    }


def create_reviewer(
    config: VibeCheckConfig,
    *,
    env: Mapping[str, str] | None = None,
) -> OpenAICompatibleReviewer:
    """Create the reviewer expected by the engine/CLI's lazy hook."""
    return OpenAICompatibleReviewer(config=config, env=env)


__all__ = [
    "AIReviewer",
    "OpenAICompatibleReviewer",
    "SemanticAIReviewer",
    "create_reviewer",
    "dry_run_payload",
]


