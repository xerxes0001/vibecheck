"""Tests for project profile detection."""

from __future__ import annotations

from pathlib import Path

from vibecheck.config import load_config
from vibecheck.engine import build_profile
from vibecheck.filesystem import build_file_index
from vibecheck.ignore import load_ignore_matcher


def profile_for(root: Path):
    config = load_config(root)
    matcher = load_ignore_matcher(root, config)
    index = build_file_index(root, config=config, matcher=matcher)
    return build_profile(index, config)


def test_detect_empty_dir(tmp_path):
    profile = profile_for(tmp_path)

    assert profile.languages == ()
    assert profile.frameworks == ()
    assert profile.package_files == ()


def test_detect_python_dir(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\ndependencies = ["fastapi>=0.110", "Flask"]\n',
        encoding="utf-8",
    )
    (tmp_path / "requirements.txt").write_text("Django==5.0\nrequests\n", encoding="utf-8")

    profile = profile_for(tmp_path)

    assert profile.languages == ("python",)
    assert profile.frameworks == ("django", "flask", "fastapi")
    assert profile.package_files == ("pyproject.toml", "requirements.txt")


def test_detect_javascript_dir(tmp_path):
    (tmp_path / "package.json").write_text(
        '{\n  "dependencies": {\n    "react": "^18.0.0",\n    "next": "^14.0.0",\n'
        '    "express": "^4.0.0"\n  }\n}\n',
        encoding="utf-8",
    )

    profile = profile_for(tmp_path)

    assert profile.languages == ("javascript",)
    assert profile.frameworks == ("react", "next", "express")
    assert profile.package_files == ("package.json",)


def test_detect_falls_back_to_extensions_without_manifest(tmp_path):
    (tmp_path / "app.py").write_text("print('hi')\n", encoding="utf-8")
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "util.py").write_text("x = 1\n", encoding="utf-8")

    profile = profile_for(tmp_path)

    assert profile.languages == ("python",)
    assert profile.package_files == ()


def test_detect_ignores_vendored_directories(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "lib.js").write_text("var x = 1;\n", encoding="utf-8")
    (tmp_path / ".git").mkdir()

    profile = profile_for(tmp_path)

    assert profile.languages == ("python",)
    assert profile.is_git_repo is True
    assert profile.file_count == 1
