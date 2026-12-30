"""Adversarial filesystem and resource-boundary tests."""

from __future__ import annotations

import dataclasses
import json
import os
import time
from pathlib import Path

import pytest

from vibecheck.config import load_config
from vibecheck.filesystem import build_file_index
from vibecheck.ignore import load_ignore_matcher


def _index(root: Path, **overrides):
    config = load_config(root)
    config = dataclasses.replace(config, offline=True, cache_enabled=False, **overrides)
    matcher = load_ignore_matcher(root, config)
    return build_file_index(root, config=config, matcher=matcher)


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlinks are unavailable")
def test_symlink_loop_and_etc_passwd_are_never_followed(tmp_path: Path):
    root = tmp_path / "project"
    root.mkdir()
    loop = root / "loop"
    os.symlink(root, loop)
    passwd = Path("/etc/passwd")
    if passwd.exists():
        os.symlink(passwd, root / "passwd.txt")
    (root / "ok.py").write_text("VALUE = 1\n", encoding="utf-8")

    started = time.monotonic()
    index = _index(root)
    elapsed = time.monotonic() - started

    assert elapsed < 5
    assert [source.relative for source in index.all_files] == ["ok.py"]
    assert index.incomplete is True
    assert all("root:x:0:0" not in source.text for source in index.all_files)
    assert all("root:x:0:0" not in warning for warning in index.warnings)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFOs are unavailable")
def test_fifo_target_does_not_hang_cli_and_marks_scan_incomplete(run_cli, tmp_path: Path):
    project = tmp_path / "project"
    project.mkdir()
    os.mkfifo(project / "pipe.py")
    (project / "ok.py").write_text("VALUE = 1\n", encoding="utf-8")
    report = tmp_path / "report.json"

    started = time.monotonic()
    result = run_cli(
        "scan",
        project,
        "--offline",
        "--no-cache",
        "--fail-on",
        "none",
        "--json",
        report,
        timeout=20,
    )
    elapsed = time.monotonic() - started

    assert result.returncode == 0, result.stderr
    assert elapsed < 10
    payload = json.loads(report.read_text(encoding="utf-8"))
    assert payload["summary"]["incomplete"] is True


def test_deep_directory_tree_does_not_hit_python_recursion_limit(tmp_path: Path):
    root = tmp_path / "deep"
    root.mkdir()
    depth = 1050
    current = root
    created: list[Path] = []
    try:
        for _ in range(depth):
            current = current / "d"
            current.mkdir()
            created.append(current)
        leaf = current / "leaf.py"
        leaf.write_text("VALUE = 1\n", encoding="utf-8")

        started = time.monotonic()
        index = _index(root)
        elapsed = time.monotonic() - started

        assert elapsed < 5
        assert len(index.all_files) == 1
        assert index.all_files[0].relative.endswith("/leaf.py")
        assert len(index.all_files[0].relative) > 2_000
    finally:
        leaf = current / "leaf.py"
        if leaf.exists():
            leaf.unlink()
        for directory in reversed(created):
            directory.rmdir()


def test_target_named_build_is_not_hidden_by_mandatory_excludes(tmp_path: Path):
    root = tmp_path / "build"
    root.mkdir()
    (root / "app.py").write_text("VALUE = 1\n", encoding="utf-8")

    index = _index(root)

    assert [source.relative for source in index.all_files] == ["app.py"]


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlinks are unavailable")
def test_explicit_output_symlink_into_target_is_contained_and_warned(
    run_cli, tmp_path: Path
):
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    output_link = tmp_path / "report.html"
    target_report = project / "report.html"
    os.symlink(target_report, output_link)

    result = run_cli(
        "scan",
        project,
        "--offline",
        "--no-cache",
        "--fail-on",
        "none",
        "--out",
        output_link,
    )

    assert result.returncode == 0, result.stderr
    assert "writing output inside the scanned folder" in result.stderr
    assert target_report.is_file()
    assert output_link.is_symlink()


def test_binary_non_utf8_and_oversized_files_are_bounded(tmp_path: Path):
    (tmp_path / "binary.py").write_bytes(b"\x00BINARY" * 5)
    (tmp_path / "non_utf8.py").write_bytes(b"VALUE = '\xff'\n")
    (tmp_path / "huge.py").write_text("x" * 1024, encoding="utf-8")
    (tmp_path / "ok.py").write_text("VALUE = 1\n", encoding="utf-8")

    index = _index(tmp_path, max_file_bytes=128)

    assert [source.relative for source in index.all_files] == ["non_utf8.py", "ok.py"]
    assert any("binary" in warning for warning in index.warnings)
    assert any("size limit" in warning for warning in index.warnings)
    assert any("UTF-8" in warning for warning in index.warnings)
    assert index.incomplete is True