"""Tests for gitignore-style ignore matching."""

from __future__ import annotations

from pathlib import Path

import pytest

from vibecheck.config import ConfigError, load_config
from vibecheck.ignore import (
    IgnoreMatcher,
    load_ignore_matcher,
    matches_any_pattern,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "core"
IGNORE_TREE = FIXTURES / "ignore-tree"


def test_load_ignore_matcher_reads_vibecheckignore():
    matcher = load_ignore_matcher(IGNORE_TREE, load_config(IGNORE_TREE))

    assert matcher.is_ignored("skip.log") is True
    assert matcher.is_ignored("keep.txt") is False


def test_negation_re_includes_a_later_file():
    matcher = load_ignore_matcher(IGNORE_TREE, load_config(IGNORE_TREE))

    assert matcher.is_ignored("skip.log") is True
    assert matcher.is_ignored("keep.log") is False


def test_anchored_pattern_only_matches_at_the_root():
    matcher = load_ignore_matcher(IGNORE_TREE, load_config(IGNORE_TREE))

    assert matcher.is_ignored("root-only.txt") is True
    assert matcher.is_ignored("src/root-only.txt") is False


def test_directory_suffix_matches_the_directory_and_children():
    matcher = load_ignore_matcher(IGNORE_TREE, load_config(IGNORE_TREE))

    assert matcher.is_ignored("docs/guide.md") is True
    assert matcher.is_ignored("docs", is_dir=True) is True


def test_double_star_matches_any_depth():
    matcher = load_ignore_matcher(IGNORE_TREE, load_config(IGNORE_TREE))

    assert matcher.is_ignored("a/hidden/note.txt") is True
    assert matcher.is_ignored("hidden/note.txt") is True
    assert matcher.is_ignored("a/hidden/keep.md") is False


def test_question_mark_matches_one_character():
    matcher = load_ignore_matcher(IGNORE_TREE, load_config(IGNORE_TREE))

    assert matcher.is_ignored("file1.txt") is True
    assert matcher.is_ignored("file12.txt") is False


def test_character_class_matches_listed_characters():
    matcher = load_ignore_matcher(IGNORE_TREE, load_config(IGNORE_TREE))

    assert matcher.is_ignored("a.txt") is True
    assert matcher.is_ignored("d.txt") is False


def test_mandatory_excludes_apply_below_the_root():
    matcher = load_ignore_matcher(IGNORE_TREE, load_config(IGNORE_TREE))

    assert matcher.is_ignored("node_modules/lib.js") is True
    assert matcher.is_ignored("src/dist/app.js") is True
    assert matcher.is_ignored("build/artifact.txt") is True
    assert matcher.is_ignored(".vercel/output/static/app.js") is True


@pytest.mark.parametrize(
    "directory",
    [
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
    ],
)
def test_mandatory_build_and_cache_directories_apply_at_any_depth(directory):
    matcher = IgnoreMatcher()

    assert matcher.is_ignored(f"{directory}/generated.js") is True
    assert matcher.is_ignored(f"packages/app/{directory}/generated.js") is True


def test_egg_info_directories_are_ignored_by_pattern():
    matcher = IgnoreMatcher()

    decision = matcher.check("src/demo.egg-info/PKG-INFO")

    assert decision.ignored is True
    assert decision.source == "mandatory"
    assert decision.pattern == "*.egg-info"


@pytest.mark.parametrize(
    "filename",
    [
        "app.min.js",
        "src/app.min.mjs",
        "styles/app.min.css",
        "vendor.bundle.js",
        "src/chunk.chunk.js",
        "src/app.js.map",
    ],
)
def test_minified_and_bundled_artifact_files_are_ignored(filename):
    matcher = IgnoreMatcher()

    decision = matcher.check(filename)

    assert decision.ignored is True
    assert decision.source == "mandatory"


@pytest.mark.parametrize(
    "filename",
    [
        ".env",
        ".env.local",
        ".env.production",
        "package.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lock",
        "pyproject.toml",
        "uv.lock",
        "poetry.lock",
        "requirements.txt",
        "requirements-dev.txt",
        "vite.config.min.js",
        "webpack.config.bundle.js",
    ],
)
def test_artifact_exclusions_never_hide_env_manifests_or_config(filename):
    matcher = IgnoreMatcher()

    assert matcher.is_ignored(filename) is False


def test_minified_artifact_rule_is_file_only():
    matcher = IgnoreMatcher()

    assert matcher.is_ignored("assets/app.min.js", is_dir=True) is False


def test_negation_cannot_re_include_a_mandatory_exclude(tmp_path):
    (tmp_path / ".vibecheckignore").write_text("!node_modules/lib.js\n", encoding="utf-8")

    matcher = load_ignore_matcher(tmp_path, load_config(tmp_path))

    assert matcher.is_ignored("node_modules/lib.js") is True
    decision = matcher.check("node_modules/lib.js")
    assert decision.ignored is True
    assert decision.source == "mandatory"


def test_ancestor_named_build_does_not_exclude_the_root(tmp_path):
    root = tmp_path / "build" / "project"
    root.mkdir(parents=True)
    (root / "app.py").write_text("x = 1\n", encoding="utf-8")

    matcher = load_ignore_matcher(root, load_config(root))

    assert matcher.is_ignored("app.py") is False


@pytest.mark.parametrize("ancestor", ["out", ".vercel", ".output"])
def test_ancestor_named_generated_directory_does_not_exclude_the_root(
    tmp_path, ancestor
):
    root = tmp_path / ancestor / "project"
    root.mkdir(parents=True)
    (root / "app.py").write_text("x = 1\n", encoding="utf-8")

    matcher = load_ignore_matcher(root, load_config(root))

    assert matcher.is_ignored("app.py") is False


def test_anchored_custom_pattern_does_not_match_nested_directory():
    matcher = IgnoreMatcher(patterns=("/dist/",), mandatory_excludes=())

    assert matcher.is_ignored("dist/app.js") is True
    assert matcher.is_ignored("src/dist/app.js") is False


def test_last_match_wins():
    matcher = IgnoreMatcher(patterns=("*.log", "!keep.log", "keep.log"))

    assert matcher.is_ignored("keep.log") is True
    assert matcher.is_ignored("other.log") is True
    assert matcher.is_ignored("notes.txt") is False


def test_config_exclude_and_includes_feed_the_matcher(tmp_path):
    (tmp_path / "vibecheck.toml").write_text(
        'schema_version = 1\n[scan]\ninclude = ["src/**"]\nexclude = ["generated/**"]\n',
        encoding="utf-8",
    )
    config = load_config(tmp_path)

    matcher = load_ignore_matcher(tmp_path, config)

    assert matcher.is_ignored("generated/x.py") is True
    assert matcher.includes == ("src/**",)


def test_invalid_pattern_is_a_config_error(tmp_path):
    (tmp_path / ".vibecheckignore").write_text("[unclosed\n", encoding="utf-8")

    with pytest.raises(ConfigError):
        load_ignore_matcher(tmp_path, load_config(tmp_path))


def test_malformed_utf8_ignore_file_warns_and_continues(tmp_path):
    (tmp_path / ".vibecheckignore").write_bytes(b"*.log\n\xff\n")

    matcher = load_ignore_matcher(tmp_path, load_config(tmp_path))

    assert matcher.is_ignored("skip.log") is True
    assert matcher.warnings


def test_matches_any_pattern_normalizes_separators():
    assert matches_any_pattern("src\\app.py", "src/*.py") is True
    assert matches_any_pattern("./src/app.py", "src/*.py") is True


def test_decision_reports_source_and_pattern(tmp_path):
    (tmp_path / ".vibecheckignore").write_text("*.log\n", encoding="utf-8")
    (tmp_path / "vibecheck.toml").write_text(
        'schema_version = 1\n[scan]\nexclude = ["mine/**"]\n', encoding="utf-8"
    )

    matcher = load_ignore_matcher(tmp_path, load_config(tmp_path))

    log_decision = matcher.check("debug.log")
    assert log_decision.ignored is True
    assert log_decision.source == "vibecheckignore"
    assert log_decision.pattern == "*.log"

    config_decision = matcher.check("mine/x.py")
    assert config_decision.ignored is True
    assert config_decision.source == "config"
    assert config_decision.pattern == "mine/**"


def test_oversized_ignore_file_is_rejected(tmp_path):
    (tmp_path / ".vibecheckignore").write_bytes(b"pattern-*.txt\n" * 30_000)

    with pytest.raises(ConfigError):
        load_ignore_matcher(tmp_path, load_config(tmp_path))
