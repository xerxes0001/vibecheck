"""Service and external-call records."""

from __future__ import annotations

from dataclasses import dataclass

from vibecheck.models import Confidence


@dataclass(frozen=True, slots=True, kw_only=True)
class ServiceCall:
    service: str
    callee: str
    file: str
    line: int
    symbol: str | None = None
    timeout_seconds: int | None = None
    confidence: Confidence = Confidence.MEDIUM


@dataclass(frozen=True, slots=True, kw_only=True)
class ExternalCall:
    service: str
    callee: str
    file: str
    line: int
    host: str = ""
    symbol: str | None = None
    timeout_seconds: int | None = None
    confidence: Confidence = Confidence.MEDIUM

