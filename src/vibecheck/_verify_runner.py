"""Git-baseline preparation and verify command orchestration."""

from __future__ import annotations

import dataclasses
import tempfile
from pathlib import Path

from vibecheck._verify_classify import classify_verification
from vibecheck.baseline import load_baseline
from vibecheck.config import ConfigError, VibeCheckConfig, load_config
from vibecheck.diff import (
    DiffSnapshot,
    export_git_tree,
    git_relative_prefix,
    read_git_diff,
)
from vibecheck.engine import run_scan
from vibecheck.models import Finding, VerifyReport


def _baseline_from_git(
    root: Path,
    git_base: str,
    config: VibeCheckConfig,
    *,
    pathspec: str | None = None,
    strip_prefix: str = "",
    target_name: str | None = None,
) -> tuple[tuple[Finding, ...], tuple[str, ...]]:
    with tempfile.TemporaryDirectory(prefix="vibecheck-baseline-") as temp:
        warnings = export_git_tree(
            root,
            git_base,
            temp,
            pathspec=pathspec,
            strip_prefix=strip_prefix,
        )
        baseline_config = dataclasses.replace(config, cache_enabled=False, cache_dir=None)
        baseline_target = Path(temp)
        if target_name is not None:
            baseline_target = baseline_target / target_name
        baseline_report = run_scan(baseline_target, config=baseline_config)
    return tuple(baseline_report.findings), warnings


def run_verify_command(
    path: Path | str,
    *,
    against: Path | str | None = None,
    git_base: str | None = None,
    config: VibeCheckConfig | None = None,
) -> VerifyReport:
    """Run a scan and classify it against a baseline file or git base tree."""
    target = Path(path)
    if not target.exists():
        raise ConfigError(f"target does not exist: {target}")
    if (against is None) == (git_base is None):
        raise ConfigError("verify requires exactly one of --against or --git-base")
    root = target if target.is_dir() else target.parent
    effective_config = config if config is not None else load_config(root)

    if against is not None:
        baseline = load_baseline(against)
        diff: DiffSnapshot | None = None
        baseline_source = str(against)
    else:
        if git_base is None:
            raise ValueError("verify requires --against or --git-base")
        repo_prefix = git_relative_prefix(root)
        if target.is_dir():
            scope_path = repo_prefix or None
            strip_prefix = repo_prefix
            baseline_target_name = None
            diff_pathspec = None
        else:
            scope_path = f"{repo_prefix}/{target.name}" if repo_prefix else target.name
            strip_prefix = repo_prefix
            baseline_target_name = target.name
            diff_pathspec = target.name
        diff = read_git_diff(root, git_base, pathspec=diff_pathspec)
        baseline, baseline_warnings = _baseline_from_git(
            root,
            git_base,
            effective_config,
            pathspec=scope_path,
            strip_prefix=strip_prefix,
            target_name=baseline_target_name,
        )
        if baseline_warnings:
            diff = dataclasses.replace(
                diff,
                warnings=tuple(dict.fromkeys((*diff.warnings, *baseline_warnings))),
            )
        baseline_source = f"git-base:{git_base}"

    current = run_scan(target, config=effective_config)
    report = classify_verification(root, baseline, current, diff=diff)
    return dataclasses.replace(
        report,
        target=str(target),
        baseline_source=baseline_source,
        git_base=git_base,
    )


