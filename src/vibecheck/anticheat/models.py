"""Anti-cheat event models."""

from __future__ import annotations

from dataclasses import dataclass

from vibecheck.models import VerifyEvidence, VerifyEvidenceKind


@dataclass(frozen=True, slots=True, kw_only=True)
class AntiCheatEvent:
    """One suspicious change found by an anti-cheat detector."""

    kind: VerifyEvidenceKind
    file: str | None
    line: int | None
    end_line: int | None = None
    snippet: str = ""
    summary: str = ""
    baseline_finding_id: str | None = None
    current_finding_id: str | None = None
    source_file: str | None = None
    source_line: int | None = None
    event_id: str = ""

    @property
    def evidence(self) -> VerifyEvidence:
        return VerifyEvidence(
            kind=self.kind,
            file=self.file,
            line=self.line,
            end_line=self.end_line,
            snippet=self.snippet,
        )
