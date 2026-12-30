"""Shared check context, snapshot helpers, and finding construction."""

from __future__ import annotations

import ast
import dataclasses
import threading
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, runtime_checkable

from vibecheck.config import VibeCheckConfig, load_config
from vibecheck.filesystem import FileIndex, SourceFile, build_file_index
from vibecheck.ignore import load_ignore_matcher
from vibecheck.models import (
    Confidence,
    Finding,
    FindingCategory,
    ProjectProfile,
    ScannerStatus,
    Severity,
    default_canonical_rule_id,
)
from vibecheck.redaction import redact_text
from vibecheck.rules import canonical_rule_id_for, category_for_rule_id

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

_SNIPPET_LIMIT = 500

# The engine sets this for the duration of a legacy check call so the
# compatibility ``iter_files`` helper reads the already-built snapshot.
_CURRENT_INDEX = threading.local()


@runtime_checkable
class Check(Protocol):
    """A built-in rule that inspects a project snapshot."""

    name: str
    version: str
    rule_ids: tuple[str, ...]

    def run(self, context: CheckContext) -> list[Finding] | CheckResult: ...


@dataclass(frozen=True, slots=True, kw_only=True)
class CheckContext:
    """Immutable inputs handed to a built-in check."""

    root: Path
    profile: ProjectProfile
    config: VibeCheckConfig
    files: FileIndex
    deadline_monotonic: float | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class CheckResult:
    """A check's ScannerStatus plus its findings."""

    status: ScannerStatus
    findings: tuple[Finding, ...] = ()


def _context_index(root: str | Path) -> FileIndex:
    root_path = Path(root)
    config_root = root_path if root_path.is_dir() else root_path.parent
    config = load_config(config_root)
    file_target = None if root_path.is_dir() else root_path.name
    matcher = load_ignore_matcher(config_root, config, file_target=file_target)
    return build_file_index(root_path, config=config, matcher=matcher)


def iter_files(root: str | Path, suffixes: Sequence[str]) -> Iterator[SourceFile]:
    """Yield snapshot text files under *root* whose suffix is in *suffixes*.

    This is the v1 compatibility helper. When called from a check running with
    a CheckContext, it reuses that immutable snapshot instead of reading disk
    again.
    """
    root_path = Path(root)
    active = getattr(_CURRENT_INDEX, "value", None)
    if isinstance(active, FileIndex):
        try:
            same_root = active.root == root_path.resolve()
        except OSError:
            same_root = False
        if same_root:
            yield from active.iter_text(suffixes)
            return
    index = _context_index(root_path)
    yield from index.iter_text(suffixes)


def build_check_context(
    root: str | Path,
    *,
    config: VibeCheckConfig | None = None,
    offline: bool | None = None,
) -> CheckContext:
    """Build a CheckContext for a standalone call (compatibility helper)."""
    root_path = Path(root)
    config_root = root_path if root_path.is_dir() else root_path.parent
    effective = config or load_config(config_root)
    if offline is not None and effective.offline is not offline:
        effective = dataclasses.replace(effective, offline=offline)
    file_target = None if root_path.is_dir() else root_path.name
    matcher = load_ignore_matcher(config_root, effective, file_target=file_target)
    index = build_file_index(root_path, config=effective, matcher=matcher)
    profile = ProjectProfile(
        root=".",
        file_count=len(index.all_files),
        ignored_count=index.ignored_count,
        total_bytes=index.total_bytes,
        warnings=index.warnings,
    )
    return CheckContext(
        root=index.root,
        profile=profile,
        config=effective,
        files=index,
    )


def coerce_context(target: CheckContext | str | Path) -> CheckContext:
    """Accept either a prepared context or a root path for check execution."""
    if isinstance(target, CheckContext):
        return target
    return build_check_context(Path(target))


def line_of(source: SourceFile, node: ast.AST) -> int | None:
    """Best-effort line number for an AST node."""
    _ = source
    value = getattr(node, "lineno", None)
    return value if isinstance(value, int) and value >= 1 else None


def fix_prompt_for(location: str, problem: str) -> str:
    return (
        f"In {location}, {problem} Fix only this issue, do not change other "
        "behaviour, then tell me in simple words what you changed and how I can "
        "test it."
    )


def make_finding(
    *,
    check: str,
    rule: str,
    canonical_rule_id: str | None = None,
    title: str,
    severity: Severity,
    confidence: Confidence | None = None,
    category: FindingCategory | None = None,
    file: str | None,
    line: int | None,
    end_line: int | None = None,
    snippet: str = "",
    symbol: str | None = None,
    explanation: str,
    impact: str,
    fix_prompt: str,
) -> Finding:
    """Build a redacted, fingerprinted finding for a built-in check."""
    _ = check
    canonical = (
        canonical_rule_id
        or canonical_rule_id_for("vibecheck", rule)
        or default_canonical_rule_id("vibecheck", rule)
    )
    resolved_category = category or category_for_rule_id(canonical)
    bounded_snippet = redact_text(snippet)[:_SNIPPET_LIMIT]
    return Finding(
        tool="vibecheck",
        rule=rule,
        canonical_rule_id=canonical,
        title=title,
        severity=severity,
        confidence=confidence or Confidence.MEDIUM,
        category=resolved_category,
        file=file,
        line=line,
        end_line=end_line,
        snippet=bounded_snippet,
        symbol=symbol,
        plain_explanation=explanation,
        what_could_happen=impact,
        fix_prompt=fix_prompt,
    )
