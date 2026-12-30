"""Untracked scans and public read-only diff/tree operations."""

from __future__ import annotations

import re
from dataclasses import replace
from pathlib import Path

from vibecheck._diff_git import (
    _ensure_git_repository,
    _filter_config_overrides,
    _validate_ref,
    _verify_commit_ref,
)
from vibecheck._diff_models import (
    ChangedFile,
    ChangeStatus,
    DiffHunk,
    DiffLine,
    DiffSnapshot,
)
from vibecheck._diff_parse import (
    _decode,
    _drop_partial_final_file,
    _literal_pathspec,
    _normalize_git_path,
    _parse_unified_diff,
    _path_within_scope,
    _read_source_text,
    _safe_source_size,
)
from vibecheck.config import ConfigError
from vibecheck.redaction import redact_text


def _untracked_changes(
    root: Path,
    existing_paths: set[str],
    *,
    scope: str | None = None,
) -> tuple[list[ChangedFile], bool, list[str]]:
    from vibecheck import diff as diff_module
    result = diff_module._run_git(
        root,
        ["ls-files", "--others", "--exclude-standard", "-z"],
        max_bytes=2 * 1024 * 1024,
        timeout=15.0,
    )
    if result.returncode != 0:
        return [], True, ["untracked files could not be listed"]
    paths = [item for item in _decode(result.stdout).split("\0") if item]
    scoped_paths: list[str] = []
    for relative in paths:
        normalized = _normalize_git_path(relative)
        if normalized is None or normalized in existing_paths:
            continue
        if not _path_within_scope(normalized, scope):
            continue
        scoped_paths.append(normalized)
    changed: list[ChangedFile] = []
    truncated = result.truncated
    warnings: list[str] = []
    if result.truncated:
        warnings.append("untracked file listing was truncated")
    total_bytes = 0
    for normalized in scoped_paths[:diff_module.MAX_UNTRACKED_FILES]:
        size = _safe_source_size(root, normalized)
        if size is None:
            continue
        cost = min(size, diff_module.MAX_SOURCE_BYTES)
        remaining = diff_module.MAX_UNTRACKED_BYTES - total_bytes
        if cost > remaining:
            truncated = True
            warnings.append("untracked files exceeded the analysis byte budget")
            break
        content = _read_source_text(root, normalized)
        if content is None:
            continue
        text_value, file_truncated = content
        total_bytes += cost
        lines = text_value.splitlines()
        diff_lines = tuple(
            DiffLine(kind="+", old_line=None, new_line=number, text=text)
            for number, text in enumerate(lines, start=1)
        )
        hunks = (
            (
                DiffHunk(
                    old_start=0,
                    old_count=0,
                    new_start=1,
                    new_count=len(diff_lines),
                    lines=diff_lines,
                ),
            )
            if diff_lines
            else ()
        )
        changed.append(
            ChangedFile(
                path=normalized,
                old_path=None,
                status=ChangeStatus.ADDED,
                hunks=hunks,
                new_content=text_value,
                truncated=file_truncated,
            )
        )
        if file_truncated:
            truncated = True
            warnings.append("an added file was truncated for analysis")
    if len(scoped_paths) > diff_module.MAX_UNTRACKED_FILES:
        truncated = True
        warnings.append("too many untracked files to analyze completely")
    return changed, truncated, warnings



def read_git_diff(
    root: Path | str,
    base_ref: str,
    *,
    pathspec: str | None = None,
) -> DiffSnapshot:
    """Return a parsed, read-only diff of *root* against *base_ref*."""
    from vibecheck import diff as diff_module
    root_path = Path(root)
    if not root_path.is_dir():
        raise ConfigError("target is not a directory")
    ref = _validate_ref(base_ref)
    scope = None
    if pathspec is not None:
        scope = _normalize_git_path(pathspec)
        if scope is None:
            raise ConfigError("invalid git pathspec")
    _ensure_git_repository(root_path)
    _verify_commit_ref(root_path, ref)
    filter_overrides = _filter_config_overrides(root_path)

    diff_args = [
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        "--no-color",
        "--full-index",
        "--unified=3",
        "--ignore-submodules=all",
        "--relative",
        ref,
    ]
    if scope is not None:
        diff_args.extend(["--", _literal_pathspec(scope)])
    else:
        diff_args.append("--")
    result = diff_module._run_git(
        root_path,
        diff_args,
        extra_config=filter_overrides,
    )
    warnings: list[str] = []
    truncated = result.truncated
    stdout = _decode(result.stdout)
    if result.returncode != 0 and not truncated:
        detail = redact_text(_decode(result.stderr).strip())[:200]
        raise ConfigError(f"git diff failed: {detail}" if detail else "git diff failed")
    if truncated:
        warnings.append("git diff output was truncated")
        stdout = _drop_partial_final_file(stdout)

    changed_files = _parse_unified_diff(stdout, root_path)
    enriched: list[ChangedFile] = []
    for changed in changed_files:
        if (
            changed.old_content
            or changed.status is ChangeStatus.ADDED
            or changed.binary
            or not changed.old_oid
            or set(changed.old_oid) == {"0"}
            or re.fullmatch(r"[0-9a-fA-F]{7,64}", changed.old_oid) is None
        ):
            enriched.append(changed)
            continue
        blob = diff_module._run_git(
            root_path,
            ["cat-file", "blob", changed.old_oid],
            max_bytes=diff_module.MAX_SOURCE_BYTES + 1,
            timeout=15.0,
        )
        if blob.returncode != 0 or blob.truncated or len(blob.stdout) > diff_module.MAX_SOURCE_BYTES:
            truncated = True
            warnings.append("an old file version was truncated for analysis")
            enriched.append(changed)
            continue
        enriched.append(replace(changed, old_content=_decode(blob.stdout)))
    changed_files = enriched
    if any(changed.truncated for changed in changed_files):
        truncated = True
        warnings.append("a changed file was truncated for analysis")
    existing_paths = {changed.path for changed in changed_files}
    untracked, untracked_truncated, untracked_warnings = _untracked_changes(
        root_path, existing_paths, scope=scope
    )
    changed_files.extend(untracked)
    truncated = truncated or untracked_truncated
    warnings.extend(untracked_warnings)
    changed_files.sort(key=lambda changed: changed.path)
    return DiffSnapshot(
        base_ref=ref,
        changed_files=tuple(changed_files),
        truncated=truncated,
        warnings=tuple(dict.fromkeys(warnings)),
    )



def export_git_tree(
    root: Path | str,
    base_ref: str,
    destination: Path | str,
    *,
    pathspec: str | None = None,
    strip_prefix: str = "",
) -> tuple[str, ...]:
    """Write the regular blobs of *base_ref* into *destination*.

    The destination is expected to be a temporary directory outside the scanned
    repository.  When *pathspec* is given only that subtree is exported, and
    *strip_prefix* removes the repository-relative prefix so paths are relative
    to the verification target.  Symlinks, submodules, and oversized blobs are
    skipped.
    """
    from vibecheck import diff as diff_module
    root_path = Path(root)
    destination_path = Path(destination)
    ref = _validate_ref(base_ref)
    scope = None
    if pathspec:
        scope = _normalize_git_path(pathspec)
        if scope is None:
            raise ConfigError("invalid git pathspec")
    prefix = strip_prefix.rstrip("/")
    if prefix:
        normalized_prefix = _normalize_git_path(prefix)
        if normalized_prefix is None:
            raise ConfigError("invalid git scope prefix")
        prefix = normalized_prefix
    _ensure_git_repository(root_path)
    _verify_commit_ref(root_path, ref)
    list_args = ["ls-tree", "-r", "-z", "--full-tree", ref]
    if scope is not None:
        list_args.extend(["--", _literal_pathspec(scope)])
    listing = diff_module._run_git(
        root_path,
        list_args,
        max_bytes=diff_module.MAX_DIFF_BYTES,
        timeout=diff_module.GIT_TIMEOUT_SECONDS,
    )
    if listing.returncode != 0:
        raise ConfigError("git tree could not be listed")
    warnings: list[str] = []
    if listing.truncated:
        warnings.append("base tree listing was truncated")
    written = 0
    for entry in _decode(listing.stdout).split("\0"):
        if not entry or "\t" not in entry:
            continue
        metadata, raw_path = entry.split("\t", 1)
        fields = metadata.split()
        if len(fields) != 3:
            continue
        mode, kind, object_id = fields
        if kind != "blob" or mode not in {"100644", "100755"}:
            continue
        normalized = _normalize_git_path(raw_path)
        if normalized is None:
            continue
        if prefix:
            if not normalized.startswith(prefix + "/"):
                continue
            normalized = normalized[len(prefix) + 1 :]
            if not normalized:
                continue
        written += 1
        if written > diff_module.MAX_BASE_FILES:
            warnings.append("too many base files; the baseline scan is partial")
            break
        blob = diff_module._run_git(
            root_path,
            ["cat-file", "blob", object_id],
            max_bytes=diff_module.MAX_SOURCE_BYTES + 1,
            timeout=15.0,
        )
        if blob.returncode != 0 or blob.truncated or len(blob.stdout) > diff_module.MAX_SOURCE_BYTES:
            warnings.append("a base file was skipped because it is too large")
            continue
        target = destination_path / normalized
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(blob.stdout)
        except OSError:
            warnings.append("a base file could not be written for the baseline scan")
    return tuple(dict.fromkeys(warnings))

