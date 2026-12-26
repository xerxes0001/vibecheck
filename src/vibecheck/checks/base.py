"""Shared pieces for VibeCheck's own checks.

These are rules we write ourselves, for mistakes that scanners like Ruff and
Bandit do not look for because they are specific to code written by asking an
AI for it. Every check reads files and returns findings; nothing is imported,
executed or written.
"""

from __future__ import annotations

import ast
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, runtime_checkable

from vibecheck.models import Finding

SKIP_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        "dist",
        "build",
        ".mypy_cache",
        ".pytest_cache",
        "site-packages",
    }
)


@runtime_checkable
class Check(Protocol):
    """A built-in rule that inspects a project folder."""

    name: str

    def run(self, root: str | Path) -> list[Finding]: ...


@dataclass(frozen=True)
class SourceFile:
    """One readable source file inside the scanned project."""

    path: Path
    relative: str
    text: str


def iter_files(root: str | Path, suffixes: Sequence[str]) -> Iterator[SourceFile]:
    """Yield text files under *root* whose suffix is in *suffixes*."""
    root_path = Path(root)
    wanted = {suffix.lower() for suffix in suffixes}
    for path in sorted(root_path.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in wanted:
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        yield SourceFile(
            path=path,
            relative=path.relative_to(root_path).as_posix(),
            text=text,
        )


def parse_python(source: SourceFile) -> ast.Module | None:
    """Parse *source* as Python, or return None when it does not parse."""
    try:
        return ast.parse(source.text, filename=source.relative)
    except SyntaxError:
        return None


def line_of(source: SourceFile, node: ast.AST) -> int | None:
    """Best-effort line number for an AST node."""
    return getattr(node, "lineno", None)


def make_finding(
    *,
    check: str,
    rule: str,
    title: str,
    severity,
    file: str | None,
    line: int | None,
    explanation: str,
    impact: str,
    fix_prompt: str,
    confidence=None,
    snippet: str = "",
) -> Finding:
    """Build a Finding with a stable id and the check's name on it."""
    from vibecheck.models import Confidence

    return Finding(
        id=f"check:{rule}:{file or 'unknown'}:{line or 0}",
        tool="vibecheck",
        rule=rule,
        title=title,
        severity=severity,
        confidence=confidence or Confidence.MEDIUM,
        file=file,
        line=line,
        snippet=snippet,
        plain_explanation=explanation,
        what_could_happen=impact,
        fix_prompt=fix_prompt,
    )


def fix_prompt_for(location: str, problem: str) -> str:
    return (
        f"In {location}, {problem} Fix only this issue, do not change other "
        "behaviour, then tell me in simple words what you changed and how I can "
        "test it."
    )
