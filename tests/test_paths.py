"""Tests for path containment, atomic writes, bounded reads and relative paths."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from vibecheck import paths
from vibecheck.errors import UsageError


def make_symlink(link: Path, target: Path) -> None:
    try:
        os.symlink(target, link, target_is_directory=target.is_dir())
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlinks not available here: {exc}")


def make_symlink_loop(link: Path) -> None:
    try:
        os.symlink(link.name, link)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlink loops not available here: {exc}")


def test_is_within_equal_descendant_sibling_and_traversal(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    (root / "src").mkdir(parents=True)
    child = root / "src" / "app.py"
    child.write_text("x = 1\n", encoding="utf-8")
    sibling = tmp_path / "proj2"
    sibling.mkdir()

    assert paths.is_within(root, root)
    assert paths.is_within(child, root)
    assert paths.is_within(root / "missing" / "new.py", root)
    assert paths.is_within(sibling / ".." / "proj" / "x.py", root)

    assert not paths.is_within(sibling, root)
    assert not paths.is_within(sibling / "x.py", root)
    assert not paths.is_within(root / ".." / "proj2", root)
    assert not paths.is_within(root / ".." / "proj2" / "x.py", root)


def test_is_within_symlink_escape(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("data", encoding="utf-8")
    (root / "inside.txt").write_text("data", encoding="utf-8")

    escape_link = root / "escape"
    make_symlink(escape_link, outside)
    inside_link = outside / "link_in"
    make_symlink(inside_link, root / "inside.txt")

    assert not paths.is_within(escape_link / "secret.txt", root)
    assert paths.is_within(escape_link / "secret.txt", outside)
    assert paths.is_within(inside_link, root)


def test_ensure_outside_returns_resolved_path(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    outside = tmp_path / "reports"
    outside.mkdir()
    target = outside / "nested" / ".." / "report.html"

    result = paths.ensure_outside(target, root)

    assert isinstance(result, Path)
    assert result.is_absolute()
    assert result == (outside / "report.html").resolve()
    assert not result.exists()


@pytest.mark.parametrize(
    "candidate",
    [
        "root",
        "child",
        "traversal",
        "missing-child",
    ],
)
def test_ensure_outside_rejects_paths_inside_root(tmp_path: Path, candidate: str) -> None:
    root = tmp_path / "proj"
    (root / "src").mkdir(parents=True)
    targets = {
        "root": root,
        "child": root / "report.html",
        "traversal": root / "src" / ".." / "report.html",
        "missing-child": root / "missing" / "report.html",
    }
    target = targets[candidate]

    with pytest.raises(UsageError, match="inside the scanned folder") as excinfo:
        paths.ensure_outside(target, root)

    message = str(excinfo.value)
    assert excinfo.value.exit_code == 2
    assert str(root.resolve()) in message
    assert "outside" in message.lower()


def test_ensure_outside_rejects_symlink_resolving_inside_root(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    link = outside / "link_to_proj"
    make_symlink(link, root)

    with pytest.raises(UsageError, match="inside the scanned folder"):
        paths.ensure_outside(link / "report.html", root)


def test_atomic_write_text_creates_replaces_and_leaves_no_temp(tmp_path: Path) -> None:
    target = tmp_path / "report.html"

    paths.atomic_write_text(target, "first line\nsecond line\n", encoding="utf-8")

    assert target.read_text(encoding="utf-8") == "first line\nsecond line\n"
    assert target.read_bytes() == b"first line\nsecond line\n"
    assert [p.name for p in tmp_path.iterdir()] == ["report.html"]

    paths.atomic_write_text(target, "new\n", encoding="utf-8")

    assert target.read_text(encoding="utf-8") == "new\n"
    assert target.read_bytes() == b"new\n"
    assert [p.name for p in tmp_path.iterdir()] == ["report.html"]


def test_atomic_write_text_handles_unicode(tmp_path: Path) -> None:
    target = tmp_path / "report.html"
    text = "café — plain language\n"
    paths.atomic_write_text(target, text)
    assert target.read_text(encoding="utf-8") == text


def test_atomic_write_text_missing_parent_raises(tmp_path: Path) -> None:
    target = tmp_path / "missing" / "report.html"

    with pytest.raises(FileNotFoundError):
        paths.atomic_write_text(target, "content")

    assert not target.parent.exists()
    assert list(tmp_path.iterdir()) == []


def test_atomic_write_text_cleans_temp_file_when_replace_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "report.html"
    target.write_text("original", encoding="utf-8")

    def failing_replace(src: str, dst: str) -> None:
        raise OSError("simulated replace failure")

    monkeypatch.setattr(paths.os, "replace", failing_replace)

    with pytest.raises(OSError, match="simulated replace failure"):
        paths.atomic_write_text(target, "replacement content")

    assert target.read_text(encoding="utf-8") == "original"
    assert [p.name for p in tmp_path.iterdir()] == ["report.html"]


def test_read_text_bounded_accepts_exact_cap_and_rejects_over(tmp_path: Path) -> None:
    data_file = tmp_path / "data.txt"
    data_file.write_bytes(b"hello")

    assert paths.read_text_bounded(data_file, max_bytes=5) == "hello"
    assert paths.read_text_bounded(data_file, max_bytes=10) == "hello"

    with pytest.raises(ValueError, match="4-byte read limit"):
        paths.read_text_bounded(data_file, max_bytes=4)

    data_file.write_bytes(b"hello!")
    with pytest.raises(ValueError, match="read limit"):
        paths.read_text_bounded(data_file, max_bytes=5)


def test_read_text_bounded_missing_file_and_negative_limit(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        paths.read_text_bounded(tmp_path / "missing.txt")

    with pytest.raises(ValueError, match="non-negative"):
        paths.read_text_bounded(tmp_path, max_bytes=-1)


def test_read_text_bounded_strips_bom_and_replaces_invalid_utf8(tmp_path: Path) -> None:
    bom_file = tmp_path / "bom.txt"
    bom_file.write_bytes(b"\xef\xbb\xbfhello")
    assert paths.read_text_bounded(bom_file) == "hello"

    bad_file = tmp_path / "bad.txt"
    bad_file.write_bytes(b"ok\xff")
    assert paths.read_text_bounded(bad_file) == "ok\ufffd"


def test_to_posix_rel_returns_forward_slash_relative_path(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    nested = root / "web" / "src"
    nested.mkdir(parents=True)
    file_path = nested / "app.js"
    file_path.write_text("console.log('hi')\n", encoding="utf-8")

    rel = paths.to_posix_rel(file_path, root)

    assert rel == "web/src/app.js"
    assert "\\" not in rel
    assert paths.to_posix_rel(root, root) == "."
    assert paths.to_posix_rel(root / "web" / "..", root) == "."


def test_to_posix_rel_rejects_paths_outside_root(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    other = tmp_path / "other.txt"
    other.write_text("x", encoding="utf-8")

    with pytest.raises(ValueError, match="outside root"):
        paths.to_posix_rel(other, root)

    with pytest.raises(ValueError, match="outside root"):
        paths.to_posix_rel(root / ".." / "other.txt", root)


def test_to_posix_rel_rejects_symlink_escape(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "secret.txt"
    secret.write_text("x", encoding="utf-8")
    link = root / "link"
    make_symlink(link, outside)

    with pytest.raises(ValueError, match="outside root"):
        paths.to_posix_rel(link / "secret.txt", root)


def test_symlink_loop_returns_false_and_raises_clean_errors(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    loop = tmp_path / "loop"
    make_symlink_loop(loop)

    assert paths.is_within(loop, root) is False
    assert paths.is_within(loop / "child.txt", root) is False
    assert paths.is_within(root, loop) is False

    with pytest.raises(UsageError, match="resolved safely"):
        paths.ensure_outside(loop / "report.html", root)
    with pytest.raises(UsageError, match="resolved safely"):
        paths.ensure_outside(tmp_path / "out" / "report.html", loop)

    with pytest.raises(ValueError, match="cannot be resolved"):
        paths.to_posix_rel(loop / "child.txt", root)
    with pytest.raises(ValueError, match="cannot be resolved"):
        paths.to_posix_rel(root / "x.py", loop)
