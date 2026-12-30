"""Checks 7 and 8: environment variables, and a .env file left in git."""

from __future__ import annotations

import fnmatch
from pathlib import Path

from vibecheck.checks.base import (
    CheckContext,
    coerce_context,
    fix_prompt_for,
    make_finding,
)
from vibecheck.filesystem import FileIndex
from vibecheck.graph.extractors.env import documented_env_names, extract_env_reads
from vibecheck.models import Confidence, Finding, Severity
from vibecheck.rules import get_rule

_EXAMPLE_FILES = (".env.example", ".env.sample", ".env.template")


def _example_names(files: FileIndex) -> set[str]:
    return set(documented_env_names(files))


def _env_names_used(files: FileIndex) -> list[tuple[str, str, int]]:
    used: dict[str, tuple[str, int]] = {}
    for read in extract_env_reads(files):
        used.setdefault(read.name, (read.file, read.line))
    return [
        (name, relative, line)
        for name, (relative, line) in sorted(used.items())
    ]


def _gitignore_covers_env(text: str) -> bool:
    ignored = False
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        negated = line.startswith("!")
        pattern = line[1:].strip() if negated else line
        pattern = pattern.removeprefix("/")
        matched = (
            pattern in {".env", "*.env", ".env*", "**/.env"}
            or fnmatch.fnmatchcase(".env", pattern)
        )
        if matched:
            ignored = not negated
    return ignored


class EnvMissingFromExampleCheck:
    """Check 7: a variable the code reads is not in .env.example."""

    name = "env-missing-from-example"
    version = "2"
    rule_ids = ("vibecheck.quality.undocumented-env",)

    def run(self, target: CheckContext | str | Path) -> list[Finding]:
        context = coerce_context(target)
        has_example = any(
            Path(source.relative).name in _EXAMPLE_FILES
            for source in context.files.all_files
        )
        if not has_example:
            return []

        documented = _example_names(context.files)
        findings: list[Finding] = []
        for name, relative, line in _env_names_used(context.files):
            if name in documented:
                continue
            location = f"{relative}:{line}"
            findings.append(
                make_finding(
                    check=self.name,
                    rule="env-not-documented",
                    canonical_rule_id="vibecheck.quality.undocumented-env",
                    title=f"{name} is read but not listed in .env.example",
                    severity=Severity.FIX_SOON,
                    confidence=Confidence.HIGH,
                    file=relative,
                    line=line,
                    snippet=f"environment variable {name}",
                    symbol=name,
                    explanation=(
                        f"The code reads the environment variable {name}, but .env.example "
                        "does not list it."
                    ),
                    impact=(
                        "Anyone setting the project up from the example file misses this "
                        "variable, and the app fails or silently uses an empty value."
                    ),
                    fix_prompt=fix_prompt_for(
                        location,
                        f"add {name}= to .env.example with a safe placeholder value and a "
                        "short comment saying what it is for.",
                    ),
                )
            )
        return findings


class EnvNotIgnoredCheck:
    """Check 8: a real .env file exists and git would commit it."""

    name = "env-not-ignored"
    version = "2"
    rule_ids = ("vibecheck.secrets.unignored-env-file",)

    def run(self, target: CheckContext | str | Path) -> list[Finding]:
        context = coerce_context(target)
        if not any(source.relative == ".env" for source in context.files.all_files):
            return []

        gitignore = next(
            (
                source.text
                for source in context.files.all_files
                if source.relative == ".gitignore"
            ),
            "",
        )
        if _gitignore_covers_env(gitignore):
            return []

        return [
            make_finding(
                check=self.name,
                rule="env-not-ignored",
                canonical_rule_id="vibecheck.secrets.unignored-env-file",
                title="A .env file exists but git would commit it",
                severity=Severity.FIX_NOW,
                confidence=Confidence.HIGH,
                file=".gitignore",
                line=None,
                snippet=".env is not ignored by .gitignore",
                symbol=".env",
                explanation=(
                    "There is a .env file in the project and .gitignore does not exclude it, "
                    "so the next commit can publish every secret inside it."
                ),
                impact=(
                    "Once pushed, the values are in the repository history. Even deleting "
                    "the file later leaves them readable to anyone with the repo."
                ),
                fix_prompt=fix_prompt_for(
                    ".gitignore",
                    "add a .env line so the file is never committed, then check git status "
                    "to confirm it is no longer listed.",
                ),
            )
        ]


env_missing_from_example_check = EnvMissingFromExampleCheck()
env_not_ignored_check = EnvNotIgnoredCheck()
CHECKS = (env_missing_from_example_check, env_not_ignored_check)
RULE_METADATA = (
    get_rule("vibecheck.quality.undocumented-env"),
    get_rule("vibecheck.secrets.unignored-env-file"),
)

__all__ = [
    "CHECKS",
    "RULE_METADATA",
    "EnvMissingFromExampleCheck",
    "EnvNotIgnoredCheck",
    "env_missing_from_example_check",
    "env_not_ignored_check",
]
