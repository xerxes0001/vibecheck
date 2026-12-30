"""Lexer data models."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Token:
    kind: str
    value: str
    line: int
    start: int
    end: int


@dataclass(frozen=True, slots=True)
class LexLine:
    code: str = ""
    comment: str = ""

@dataclass(frozen=True, slots=True)
class JsFunctionSpan:
    start_index: int
    end_index: int
    symbol: str
    start_line: int
    end_line: int
