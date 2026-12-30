"""Database extraction records."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True, kw_only=True)
class DbTable:
    name: str
    schema: str = ""
    file: str = ""
    line: int = 1
    rls_enabled: bool | None = None
    source: str = "sql"


@dataclass(frozen=True, slots=True, kw_only=True)
class DbQuery:
    operation: str
    tables: tuple[str, ...]
    file: str
    line: int
    source: str = "sql"
    bounded: bool = False
    raw: str = ""
