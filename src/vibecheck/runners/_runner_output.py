"""Runner output validation and filesystem helpers."""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from vibecheck.config import VibeCheckConfig, load_config
from vibecheck.filesystem import build_file_index
from vibecheck.ignore import load_ignore_matcher
from vibecheck.models import (
    Finding,
    ProjectProfile,
    ScannerState,
    normalize_relative_path,
)
from vibecheck.redaction import redact_finding, redact_text
from vibecheck.runners._runner_models import (
    _MAX_DIRECT_TARGETS,
    _REASON_LIMIT,
    _SNIPPET_LIMIT,
    RunnerContext,
    ToolResult,
)


def _failure_reason(stderr_data: bytes, returncode: int) -> str:
    text = stderr_data.decode("utf-8", errors="replace")
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    useful = ""
    for line in lines:
        lowered = line.lower()
        if "error" in lowered or "cannot" in lowered or "not found" in lowered:
            useful = line
            break
    if not useful and lines:
        useful = lines[-1]
    if not useful:
        return f"scanner exited with code {returncode}"
    return redact_text(useful)[:_REASON_LIMIT]


def _validate_finding(
    finding: object, allowed_paths: frozenset[str] | None = None
) -> Finding:
    if not isinstance(finding, Finding):
        raise TypeError("parser returned a non-Finding object")
    if allowed_paths is not None and (
        finding.file is None or finding.file not in allowed_paths
    ):
        raise ValueError("scanner reported a path outside the snapshot")
    if finding.file is not None:
        normalized = normalize_relative_path(finding.file)
        if normalized is None:
            raise ValueError("scanner returned an empty path")
        parts = normalized.split("/")
        if (
            normalized.startswith("/")
            or ".." in parts
            or (len(normalized) > 1 and normalized[1] == ":")
        ):
            raise ValueError("scanner returned a path outside the target")
    capped = finding
    if len(finding.snippet) > _SNIPPET_LIMIT:
        capped = Finding(
            id=finding.id,
            fingerprint=finding.fingerprint,
            tool=finding.tool,
            rule=finding.rule,
            canonical_rule_id=finding.canonical_rule_id,
            title=finding.title,
            severity=finding.severity,
            confidence=finding.confidence,
            category=finding.category,
            file=finding.file,
            line=finding.line,
            end_line=finding.end_line,
            snippet=finding.snippet[:_SNIPPET_LIMIT],
            symbol=finding.symbol,
            plain_explanation=finding.plain_explanation,
            what_could_happen=finding.what_could_happen,
            fix_prompt=finding.fix_prompt,
        )
    return redact_finding(capped)


def relative_path(filename: object, root: str | Path) -> str | None:
    """Return a root-relative POSIX path, or None when it is outside *root*."""
    if not isinstance(filename, str) or not filename:
        return None
    candidate = Path(filename)
    root_path = Path(root).resolve()
    try:
        resolved = (
            candidate.resolve()
            if candidate.is_absolute()
            else (root_path / candidate).resolve()
        )
        relative = resolved.relative_to(root_path).as_posix()
    except (ValueError, OSError):
        return None
    if relative == ".":
        return None
    return relative


def missing_binary_result(binary: str) -> ToolResult | None:
    """Return a MISSING result when *binary* is not installed."""
    if resolve_binary(binary) is None:
        return ToolResult(
            status=ScannerState.MISSING,
            reason=f"{Path(binary).name} is not installed",
        )
    return None


def allowed_paths_for(context: RunnerContext) -> frozenset[str]:
    """Relative paths a scanner is allowed to report for this snapshot."""
    return frozenset(source.relative for source in context.files.all_files)


def require_relative_path(filename: object, root: str | Path) -> str:
    """Resolve a scanner-reported path, failing closed when it leaves *root*."""
    relative = relative_path(filename, root)
    if relative is None:
        raise ValueError("scanner reported a file outside the scanned target")
    return relative


@contextmanager
def scanner_targets(
    context: RunnerContext, *, suffixes: frozenset[str] | None = None
) -> Iterator[tuple[Path, list[str]]]:
    """Yield (cwd, targets) that cover exactly the snapshot's files."""
    files = context.files.all_files
    if suffixes is not None:
        files = tuple(
            source for source in files if source.path.suffix.lower() in suffixes
        )
    if not files:
        yield context.root, []
        return
    if len(files) <= _MAX_DIRECT_TARGETS:
        yield context.root, [str(source.path) for source in files]
        return
    with snapshot_mirror(context) as mirror:
        yield mirror, [str(mirror)]


@contextmanager
def snapshot_mirror(context: RunnerContext) -> Iterator[Path]:
    """Mirror the snapshot's files into a private temp directory."""
    with tempfile.TemporaryDirectory(prefix="vibecheck-scan-") as temp:
        mirror = Path(temp)
        for source in context.files.all_files:
            destination = mirror / source.relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            try:
                os.link(source.path, destination)
            except OSError:
                shutil.copyfile(source.path, destination)
        yield mirror


def scan_targets(context: RunnerContext) -> list[str]:
    """Paths a scanner should be pointed at for this context."""
    if context.files.single_file is not None:
        return [str(context.files.root / context.files.single_file)]
    if len(context.files.all_files) <= _MAX_DIRECT_TARGETS:
        return [str(source.path) for source in context.files.all_files]
    return [str(context.root)]


def context_for_root(
    target: str | Path,
    *,
    config: VibeCheckConfig | None = None,
) -> RunnerContext:
    """Build a runner context for a standalone call (tests and tools)."""
    path = Path(target)
    config_root = path if path.is_dir() else path.parent
    effective = config or load_config(config_root)
    file_target = path.name if path.is_file() else None
    matcher = load_ignore_matcher(config_root, effective, file_target=file_target)
    index = build_file_index(path, config=effective, matcher=matcher)
    profile = ProjectProfile(
        root=".",
        file_count=len(index.all_files),
        ignored_count=index.ignored_count,
        total_bytes=index.total_bytes,
        warnings=index.warnings,
    )
    return RunnerContext(
        root=index.root,
        profile=profile,
        config=effective,
        files=index,
    )




def resolve_binary(binary: str) -> str | None:
    """Find *binary* on PATH or next to the active Python interpreter."""
    if not binary:
        return None
    if os.sep in binary or (os.altsep and os.altsep in binary):
        path = Path(binary)
        return str(path) if path.exists() else None
    found = shutil.which(binary)
    if found:
        return found
    sibling = Path(sys.executable).absolute().parent / binary
    if sibling.is_file():
        return str(sibling)
    return None
