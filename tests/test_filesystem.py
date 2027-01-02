"""Tests for the bounded, read-only project snapshot."""

from __future__ import annotations

import dataclasses
import os
import time
from pathlib import Path

import pytest

from vibecheck.config import load_config
from vibecheck.filesystem import FileIndex, ScanInterrupted, build_file_index
from vibecheck.ignore import load_ignore_matcher

OUTSIDE_CONTENT = "OUTSIDE-SECRET-BYTES"


_HAS_MKFIFO = hasattr(os, "mkfifo")


def make_index(root: Path, **config_overrides) -> FileIndex:
    config = load_config(root)
    if config_overrides:
        config = dataclasses.replace(config, **config_overrides)
    matcher = load_ignore_matcher(root, config)
    return build_file_index(root, config=config, matcher=matcher)


def test_reads_regular_text_files_in_sorted_order(tmp_path):
    (tmp_path / "b.py").write_text("b = 1\n", encoding="utf-8")
    (tmp_path / "a.py").write_text("a = 1\n", encoding="utf-8")
    (tmp_path / "dir").mkdir()
    (tmp_path / "dir" / "c.py").write_text("c = 1\n", encoding="utf-8")

    index = make_index(tmp_path)

    assert [source.relative for source in index.all_files] == ["a.py", "b.py", "dir/c.py"]
    assert all(len(source.sha256) == 64 for source in index.all_files)


def test_escaping_symlink_is_never_read(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (tmp_path / "outside.txt").write_text(OUTSIDE_CONTENT, encoding="utf-8")
    os.symlink(tmp_path / "outside.txt", root / "escape.py")
    (root / "ok.py").write_text("x = 1\n", encoding="utf-8")

    index = make_index(root)

    assert [source.relative for source in index.all_files] == ["ok.py"]
    assert all(OUTSIDE_CONTENT not in source.text for source in index.all_files)
    assert index.warnings
    assert all("outside" not in warning.lower() for warning in index.warnings)


def test_directory_symlink_is_not_followed(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text(OUTSIDE_CONTENT, encoding="utf-8")
    root = tmp_path / "project"
    root.mkdir()
    os.symlink(outside, root / "link")
    (root / "ok.py").write_text("x = 1\n", encoding="utf-8")

    index = make_index(root)

    assert [source.relative for source in index.all_files] == ["ok.py"]
    assert all(OUTSIDE_CONTENT not in source.text for source in index.all_files)


@pytest.mark.skipif(not _HAS_MKFIFO, reason="mkfifo is POSIX only")
def test_fifo_is_skipped_without_opening(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    os.mkfifo(root / "pipe.py")
    (root / "ok.py").write_text("x = 1\n", encoding="utf-8")

    index = make_index(root)

    assert [source.relative for source in index.all_files] == ["ok.py"]
    assert any("special" in warning for warning in index.warnings)


def test_binary_python_file_is_skipped(tmp_path):
    (tmp_path / "binary.py").write_bytes(b"\x00\x01binary\x00")
    (tmp_path / "ok.py").write_text("x = 1\n", encoding="utf-8")

    index = make_index(tmp_path)

    assert [source.relative for source in index.all_files] == ["ok.py"]
    assert any("binary" in warning for warning in index.warnings)


def test_invalid_utf8_is_replaced_and_warned(tmp_path):
    (tmp_path / "bad_encoding.py").write_bytes(b"caf\xe9 = 1\n")

    index = make_index(tmp_path)

    source = index.read("bad_encoding.py")
    assert source.text.startswith("caf")
    assert "\ufffd" in source.text
    assert any("UTF-8" in warning for warning in index.warnings)


def test_oversized_file_is_not_read(tmp_path):
    (tmp_path / "big.py").write_text("x = 1\n" * 100, encoding="utf-8")
    (tmp_path / "small.py").write_text("x = 1\n", encoding="utf-8")

    index = make_index(tmp_path, max_file_bytes=32)

    assert [source.relative for source in index.all_files] == ["small.py"]
    assert all(source.size <= 32 for source in index.all_files)
    assert any("size limit" in warning for warning in index.warnings)


def test_file_count_limit_marks_index_incomplete(tmp_path):
    for number in range(5):
        (tmp_path / f"f{number}.py").write_text("x = 1\n", encoding="utf-8")

    index = make_index(tmp_path, max_files=2)

    assert len(index.all_files) == 2
    assert index.incomplete is True
    assert any("limit" in warning for warning in index.warnings)


def test_total_byte_limit_marks_index_incomplete(tmp_path):
    (tmp_path / "a.py").write_text("x" * 50, encoding="utf-8")
    (tmp_path / "b.py").write_text("y" * 50, encoding="utf-8")

    index = make_index(tmp_path, max_total_file_bytes=60)

    assert len(index.all_files) <= 1
    assert index.incomplete is True


def test_iter_text_filters_by_suffix_and_size(tmp_path):
    (tmp_path / "a.py").write_text("a = 1\n", encoding="utf-8")
    (tmp_path / "b.js").write_text("let b = 1;\n", encoding="utf-8")
    (tmp_path / "big.py").write_text("x = 1\n" * 20, encoding="utf-8")

    index = make_index(tmp_path)
    py_files = list(index.iter_text((".py",), max_bytes=20))

    assert [source.relative for source in py_files] == ["a.py"]


def test_deadline_raises_scan_interrupted(tmp_path):
    (tmp_path / "a.py").write_text("a = 1\n", encoding="utf-8")
    index = make_index(tmp_path)
    index.deadline_monotonic = time.monotonic() - 1

    with pytest.raises(ScanInterrupted) as error:
        list(index.iter_text((".py",)))
    assert error.value.timed_out is True


def test_expired_deadline_interrupts_the_snapshot(tmp_path):
    (tmp_path / "a.py").write_text("a = 1\n", encoding="utf-8")
    config = load_config(tmp_path)
    matcher = load_ignore_matcher(tmp_path, config)

    with pytest.raises(ScanInterrupted):
        build_file_index(
            tmp_path,
            config=config,
            matcher=matcher,
            deadline_monotonic=time.monotonic() - 1,
        )


def test_read_missing_file_raises_file_not_found(tmp_path):
    (tmp_path / "a.py").write_text("a = 1\n", encoding="utf-8")
    index = make_index(tmp_path)

    with pytest.raises(FileNotFoundError):
        index.read("nope.py")


def test_digest_for_is_stable_and_sensitive_to_content(tmp_path):
    (tmp_path / "a.py").write_text("a = 1\n", encoding="utf-8")
    (tmp_path / "b.py").write_text("b = 1\n", encoding="utf-8")

    first = make_index(tmp_path).digest_for(["a.py", "b.py"])
    second = make_index(tmp_path).digest_for(["b.py", "a.py"])
    assert first == second
    assert len(first) == 64

    (tmp_path / "a.py").write_text("a = 2\n", encoding="utf-8")
    third = make_index(tmp_path).digest_for(["a.py", "b.py"])
    assert third != first


def test_explicit_file_target_is_scanned_even_if_ignored(tmp_path):
    (tmp_path / ".vibecheckignore").write_text("*.py\n", encoding="utf-8")
    target = tmp_path / "app.py"
    target.write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "other.py").write_text("y = 2\n", encoding="utf-8")

    config = load_config(tmp_path)
    matcher = load_ignore_matcher(tmp_path, config, file_target="app.py")
    index = build_file_index(target, config=config, matcher=matcher)

    assert [source.relative for source in index.all_files] == ["app.py"]
    assert index.single_file == "app.py"


def test_ignored_directory_is_not_traversed(tmp_path):
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "lib.js").write_text("let x = 1;\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")

    index = make_index(tmp_path)

    assert [source.relative for source in index.all_files] == ["app.py"]


def test_generated_build_cache_and_deploy_directories_are_not_snapshotted(tmp_path):
    generated = (
        ".vercel/output/static/app.js",
        ".netlify/functions/api.js",
        ".output/server/index.mjs",
        ".nuxt/app.js",
        ".svelte-kit/output.js",
        ".turbo/cache.js",
        ".parcel-cache/data.js",
        ".vite/deps.js",
        ".expo/bundle.js",
        ".wrangler/worker.js",
        ".astro/generated.js",
        ".cache/data.js",
        ".ruff_cache/cache.js",
        "coverage/index.html",
        "out/index.html",
        "storybook-static/index.html",
        "htmlcov/index.html",
        "src/demo.egg-info/PKG-INFO",
    )
    for relative in generated:
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("generated\n", encoding="utf-8")
    (tmp_path / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")

    index = make_index(tmp_path)

    assert [source.relative for source in index.all_files] == ["src/app.py"]


@pytest.mark.parametrize("ancestor", ["out", ".vercel"])
def test_snapshot_root_below_generated_directory_name_is_not_hidden(tmp_path, ancestor):
    root = tmp_path / ancestor / "project"
    root.mkdir(parents=True)
    (root / "app.py").write_text("x = 1\n", encoding="utf-8")

    index = make_index(root)

    assert [source.relative for source in index.all_files] == ["app.py"]


def test_minified_artifacts_are_skipped_but_env_and_manifests_are_kept(tmp_path):
    artifacts = (
        "app.min.js",
        "app.min.mjs",
        "styles/app.min.css",
        "vendor.bundle.js",
        "src/chunk.chunk.js",
        "src/app.js.map",
    )
    for relative in artifacts:
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("minified\n", encoding="utf-8")
    kept = (
        ".env",
        ".env.example",
        ".env.production",
        "package.json",
        "requirements.txt",
        "src/main.js",
        "vite.config.min.js",
    )
    for relative in kept:
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}\n", encoding="utf-8")

    index = make_index(tmp_path)

    assert [source.relative for source in index.all_files] == sorted(kept)
    assert index.ignored_count == len(artifacts)


def test_explicit_minified_file_target_is_still_scanned(tmp_path):
    target = tmp_path / "app.min.js"
    target.write_text("let x = 1;\n", encoding="utf-8")
    config = load_config(tmp_path)
    matcher = load_ignore_matcher(tmp_path, config, file_target="app.min.js")

    index = build_file_index(target, config=config, matcher=matcher)

    assert [source.relative for source in index.all_files] == ["app.min.js"]


@pytest.mark.skipif(not _HAS_MKFIFO, reason="mkfifo is POSIX only")
def test_fifo_file_target_is_rejected_without_hanging(tmp_path):
    import json
    import subprocess
    import sys

    fifo = tmp_path / "pipe.py"
    os.mkfifo(fifo)
    source_root = Path(__file__).resolve().parents[1] / "src"
    script = (
        "import json, sys\n"
        f"sys.path.insert(0, {str(source_root)!r})\n"
        "from pathlib import Path\n"
        "from vibecheck.config import load_config\n"
        "from vibecheck.filesystem import build_file_index\n"
        "from vibecheck.ignore import load_ignore_matcher\n"
        "target = Path(sys.argv[1])\n"
        "config = load_config(target.parent)\n"
        "matcher = load_ignore_matcher(target.parent, config, file_target=target.name)\n"
        "index = build_file_index(target, config=config, matcher=matcher)\n"
        "print(json.dumps({'files': [s.relative for s in index.all_files], 'incomplete': index.incomplete}))\n"
    )
    completed = subprocess.run(
        [sys.executable, "-c", script, str(fifo)],
        capture_output=True,
        text=True,
        timeout=3,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr
    payload = json.loads(completed.stdout)
    assert payload["files"] == []
    assert payload["incomplete"] is True


def test_fifo_target_is_not_opened_in_process(tmp_path):
    import threading

    fifo = tmp_path / "pipe.py"
    os.mkfifo(fifo)
    outcome: dict[str, object] = {}

    def run() -> None:
        try:
            outcome["index"] = make_index(fifo)
        except Exception as error:  # noqa: BLE001
            outcome["error"] = error

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(2.0)

    assert not thread.is_alive(), "FIFO target blocked the scan"
    index = outcome["index"]
    assert index.all_files == ()
    assert index.incomplete is True
    assert any("special" in warning for warning in index.warnings)


def test_skipped_symlink_marks_the_snapshot_incomplete(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (tmp_path / "outside.txt").write_text("x", encoding="utf-8")
    os.symlink(tmp_path / "outside.txt", root / "escape.py")
    (root / "ok.py").write_text("x = 1\n", encoding="utf-8")

    index = make_index(root)

    assert index.incomplete is True


def test_directory_symlink_marks_the_snapshot_incomplete(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text("x = 1\n", encoding="utf-8")
    os.symlink(outside, root / "link")
    (root / "ok.py").write_text("x = 1\n", encoding="utf-8")

    index = make_index(root)

    assert index.incomplete is True


def test_fifo_in_directory_marks_the_snapshot_incomplete(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    os.mkfifo(root / "pipe.py")
    (root / "ok.py").write_text("x = 1\n", encoding="utf-8")

    index = make_index(root)

    assert index.incomplete is True


def test_digest_for_preserves_duplicate_file_multiplicity(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "b.py").write_text("x = 1\n", encoding="utf-8")

    index = make_index(tmp_path)

    assert index.digest_for(["a.py", "a.py"]) != index.digest_for(["a.py"])
    assert index.digest_for(["a.py", "b.py"]) == index.digest_for(["b.py", "a.py"])
