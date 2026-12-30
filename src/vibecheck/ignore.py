"""Gitignore-style matching for VibeCheck's ignore rules.

Patterns from ``.vibecheckignore``, ``[scan].exclude`` and the CLI feed one
matcher. Rules are evaluated in order with last-match-wins semantics, then
the mandatory vendor/build exclusions are applied last and can never be
negated.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from vibecheck.config import ConfigError, VibeCheckConfig
from vibecheck.models import normalize_relative_path

_IGNORE_FILE_LIMIT = 262_144

MANDATORY_EXCLUDE_NAMES: tuple[str, ...] = (
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "dist",
    "build",
    ".next",
    ".vercel",
    ".netlify",
    ".output",
    ".nuxt",
    ".svelte-kit",
    ".turbo",
    ".parcel-cache",
    ".vite",
    ".expo",
    ".wrangler",
    ".astro",
    ".cache",
    ".ruff_cache",
    "coverage",
    "out",
    "storybook-static",
    "htmlcov",
    "*.egg-info",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    "site-packages",
)

MANDATORY_EXCLUDE_FILE_GLOBS: tuple[str, ...] = (
    "*.min.js",
    "*.min.mjs",
    "*.min.css",
    "*.bundle.js",
    "*.chunk.js",
    "*.map",
)

_PROTECTED_MANIFEST_FILENAMES = frozenset(
    {
        ".gitignore",
        "bun.lock",
        "package-lock.json",
        "package.json",
        "pipfile",
        "pipfile.lock",
        "pnpm-lock.yaml",
        "poetry.lock",
        "pyproject.toml",
        "requirements.txt",
        "setup.cfg",
        "setup.py",
        "uv.lock",
        "yarn.lock",
    }
)


@dataclass(frozen=True)
class IgnoreDecision:
    """Why a path was or was not ignored."""

    ignored: bool
    source: str | None = None
    pattern: str | None = None


def _translate_class(pattern: str, start: int) -> tuple[str, int]:
    index = start + 1
    if index < len(pattern) and pattern[index] in "!^":
        index += 1
    if index < len(pattern) and pattern[index] == "]":
        index += 1
    while index < len(pattern) and pattern[index] != "]":
        index += 1
    if index >= len(pattern):
        raise ValueError("unclosed character class")
    body = pattern[start + 1 : index]
    negated = body.startswith(("!", "^"))
    if negated:
        body = body[1:]
    body = body.replace("\\", "\\\\").replace("]", "\\]").replace("[", "\\[")
    return f"[{'^' if negated else ''}{body}]", index + 1


@lru_cache(maxsize=2048)
def _compile_glob(pattern: str) -> re.Pattern[str]:
    pieces: list[str] = []
    index = 0
    length = len(pattern)
    while index < length:
        char = pattern[index]
        if char == "*":
            if index + 1 < length and pattern[index + 1] == "*":
                if index + 2 < length and pattern[index + 2] == "/":
                    pieces.append("(?:.*/)?")
                    index += 3
                else:
                    pieces.append(".*")
                    index += 2
            else:
                pieces.append("[^/]*")
                index += 1
        elif char == "?":
            pieces.append("[^/]")
            index += 1
        elif char == "[":
            piece, index = _translate_class(pattern, index)
            pieces.append(piece)
        else:
            pieces.append(re.escape(char))
            index += 1
    return re.compile("".join(pieces))


def _normalize_pattern(pattern: str) -> tuple[str, bool, bool]:
    """Return (pattern, dir_only, anchored) or raise ValueError."""
    text = (pattern or "").strip().replace("\\", "/")
    text = text.removeprefix("!")
    if not text:
        raise ValueError("empty ignore pattern")
    if "\n" in text or "\x00" in text:
        raise ValueError("invalid character in ignore pattern")
    dir_only = text.endswith("/")
    text = text.rstrip("/")
    if not text:
        raise ValueError("empty ignore pattern")
    anchored = text.startswith("/") or "/" in text
    text = text.removeprefix("/")
    if not text:
        raise ValueError("empty ignore pattern")
    _compile_glob(text)
    return text, dir_only, anchored


def matches_any_pattern(
    relative_path: str, pattern: str, *, is_dir: bool = False
) -> bool:
    """True when *relative_path* matches one gitignore-style *pattern*."""
    path = normalize_relative_path(relative_path)
    if path is None:
        return False
    body, dir_only, anchored = _normalize_pattern(pattern)
    regex = _compile_glob(body)
    segments = path.split("/")

    if anchored:
        if regex.fullmatch(path):
            return is_dir or not dir_only
        for cut in range(len(segments) - 1, 0, -1):
            prefix = "/".join(segments[:cut])
            if regex.fullmatch(prefix):
                return True
        return False

    for index, segment in enumerate(segments):
        is_last = index == len(segments) - 1
        if dir_only and is_last and not is_dir:
            continue
        if regex.fullmatch(segment):
            return True
    return False


def _matches_mandatory_component(
    relative_path: str, names: tuple[str, ...]
) -> str | None:
    segments = relative_path.split("/")
    for name in names:
        if any(char in name for char in "*?["):
            if any(fnmatch.fnmatchcase(segment, name) for segment in segments):
                return name
        elif name in segments:
            return name
    return None


def _is_protected_artifact_filename(filename: str) -> bool:
    lowered = filename.lower()
    if lowered.startswith(".env"):
        return True
    if lowered in _PROTECTED_MANIFEST_FILENAMES:
        return True
    if lowered.startswith("requirements") and lowered.endswith(".txt"):
        return True
    if lowered.startswith("config.") or ".config." in lowered or lowered.endswith(".config"):
        return True
    return lowered.startswith((".eslintrc", ".prettierrc", ".babelrc", ".stylelintrc"))


def _matches_mandatory_file_glob(relative_path: str) -> str | None:
    filename = relative_path.rsplit("/", 1)[-1]
    if _is_protected_artifact_filename(filename):
        return None
    for pattern in MANDATORY_EXCLUDE_FILE_GLOBS:
        if fnmatch.fnmatchcase(filename, pattern):
            return pattern
    return None


class IgnoreMatcher:
    """Evaluate ordered ignore patterns plus mandatory exclusions."""

    def __init__(
        self,
        patterns: tuple[str, ...] = (),
        *,
        includes: tuple[str, ...] = (),
        mandatory_excludes: tuple[str, ...] = MANDATORY_EXCLUDE_NAMES,
        warnings: tuple[str, ...] = (),
        pattern_sources: tuple[str, ...] | None = None,
        file_target: str | None = None,
    ) -> None:
        self.patterns = tuple(patterns)
        self.includes = tuple(includes)
        self.mandatory_excludes = tuple(mandatory_excludes)
        self.warnings = tuple(warnings)
        self.pattern_sources = tuple(pattern_sources or ("ignore",) * len(self.patterns))
        self.file_target = normalize_relative_path(file_target)

    def check(self, relative_path: str, *, is_dir: bool = False) -> IgnoreDecision:
        path = normalize_relative_path(relative_path)
        if path is None:
            return IgnoreDecision(False)
        if self.file_target is not None and path == self.file_target:
            return IgnoreDecision(False)

        decision = IgnoreDecision(False)
        for index, pattern in enumerate(self.patterns):
            negated = pattern.startswith("!")
            body = pattern[1:] if negated else pattern
            if matches_any_pattern(path, body, is_dir=is_dir):
                source = (
                    self.pattern_sources[index]
                    if index < len(self.pattern_sources)
                    else "ignore"
                )
                decision = IgnoreDecision(ignored=not negated, source=source, pattern=pattern)

        mandatory_match = _matches_mandatory_component(
            path, self.mandatory_excludes
        )
        if mandatory_match is not None:
            return IgnoreDecision(
                ignored=True, source="mandatory", pattern=mandatory_match
            )
        if not is_dir:
            artifact_match = _matches_mandatory_file_glob(path)
            if artifact_match is not None:
                return IgnoreDecision(
                    ignored=True, source="mandatory", pattern=artifact_match
                )
        return decision

    def is_ignored(self, relative_path: str, *, is_dir: bool = False) -> bool:
        return self.check(relative_path, is_dir=is_dir).ignored


def _validate_pattern(pattern: str) -> None:
    try:
        _normalize_pattern(pattern)
    except ValueError as error:
        raise ConfigError(f"invalid ignore pattern ({error})") from None


def load_ignore_matcher(
    root: Path,
    config: VibeCheckConfig,
    *,
    file_target: str | None = None,
) -> IgnoreMatcher:
    """Load root ``.vibecheckignore`` plus config exclusions and includes."""
    root_path = Path(root)
    patterns: list[str] = []
    sources: list[str] = []
    warnings: list[str] = []

    ignore_file = root_path / ".vibecheckignore"
    if root_path.is_dir() and ignore_file.is_file():
        try:
            with open(ignore_file, "rb") as handle:
                raw_bytes = handle.read(_IGNORE_FILE_LIMIT + 1)
        except OSError:
            warnings.append("could not read the ignore file")
        else:
            if len(raw_bytes) > _IGNORE_FILE_LIMIT:
                raise ConfigError("the ignore file is too large")
            try:
                text = raw_bytes.decode("utf-8")
            except UnicodeDecodeError:
                text = raw_bytes.decode("utf-8", errors="replace")
                warnings.append(
                    "the ignore file contained invalid UTF-8; it was decoded with replacement"
                )
            for raw_line in text.splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                _validate_pattern(line)
                patterns.append(line)
                sources.append("vibecheckignore")

    for pattern in config.exclude:
        _validate_pattern(pattern)
        patterns.append(pattern)
        sources.append("config")

    for pattern in config.include:
        _validate_pattern(pattern)

    return IgnoreMatcher(
        tuple(patterns),
        includes=tuple(config.include),
        warnings=tuple(dict.fromkeys(warnings)),
        pattern_sources=tuple(sources),
        file_target=file_target,
    )


__all__ = [
    "MANDATORY_EXCLUDE_FILE_GLOBS",
    "MANDATORY_EXCLUDE_NAMES",
    "IgnoreDecision",
    "IgnoreMatcher",
    "load_ignore_matcher",
    "matches_any_pattern",
]
