"""Read-only git diff tests."""

from __future__ import annotations

import os
import shlex
import subprocess
from pathlib import Path

import pytest

import vibecheck.diff as diff_module
from vibecheck.config import ConfigError
from vibecheck.diff import ChangeStatus, read_git_diff

_GIT_ENV = {
    **os.environ,
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_TERMINAL_PROMPT": "0",
}


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        env=_GIT_ENV,
    )


def _make_repo(tmp_path: Path, files: dict[str, str]) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "test@example.invalid")
    _git(repo, "config", "user.name", "Test User")
    for relative, content in files.items():
        path = repo / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "initial")
    return repo


def test_unchanged_tree_has_no_changes(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, {"app.py": "print('hello')\n"})

    snapshot = read_git_diff(repo, "HEAD")

    assert snapshot.changed_files == ()
    assert snapshot.is_empty()


def test_modified_file_reports_added_and_removed_lines(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, {"app.py": "one\ntwo\nthree\n"})
    (repo / "app.py").write_text("one\nTWO\nthree\nfour\n", encoding="utf-8")

    snapshot = read_git_diff(repo, "HEAD")

    changed = snapshot.by_path("app.py")
    assert changed is not None
    assert changed.status is ChangeStatus.MODIFIED
    assert [line.text for line in changed.removed_lines] == ["two"]
    assert [line.text for line in changed.added_lines] == ["TWO", "four"]
    assert changed.added_line_numbers == frozenset({2, 4})
    # Git on Windows may hand back CRLF line endings; the diff model keeps whatever
    # git produced, so compare with line endings normalised.
    assert changed.new_content.replace("\r\n", "\n") == "one\nTWO\nthree\nfour\n"


def test_added_and_deleted_files(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, {"keep.py": "keep\n", "old.py": "old\n"})
    (repo / "old.py").unlink()
    (repo / "new.py").write_text("new\n", encoding="utf-8")
    _git(repo, "add", "-A")

    snapshot = read_git_diff(repo, "HEAD")

    added = snapshot.by_path("new.py")
    deleted = snapshot.by_path("old.py")
    assert added is not None and added.status is ChangeStatus.ADDED
    assert [line.text for line in added.added_lines] == ["new"]
    assert deleted is not None and deleted.status is ChangeStatus.DELETED
    assert [line.text for line in deleted.removed_lines] == ["old"]


def test_untracked_files_are_included_as_additions(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, {"app.py": "print('hello')\n"})
    (repo / "new_file.py").write_text("token = 'placeholder-value'\n", encoding="utf-8")

    snapshot = read_git_diff(repo, "HEAD")

    changed = snapshot.by_path("new_file.py")
    assert changed is not None
    assert changed.status is ChangeStatus.ADDED
    assert changed.added_line_numbers == frozenset({1})


def test_base_ref_selects_older_commit(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, {"app.py": "one\n"})
    (repo / "app.py").write_text("one\ntwo\n", encoding="utf-8")
    _git(repo, "commit", "-qam", "second")

    snapshot = read_git_diff(repo, "HEAD~1")

    changed = snapshot.by_path("app.py")
    assert changed is not None
    assert [line.text for line in changed.added_lines] == ["two"]


def test_line_mapping_survives_insertions_and_deletions(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, {"app.py": "one\ntwo\nthree\n"})
    (repo / "app.py").write_text("zero\none\nthree\n", encoding="utf-8")

    changed = read_git_diff(repo, "HEAD").by_path("app.py")

    assert changed is not None
    assert changed.new_line_for_old(1) == 2
    assert changed.new_line_for_old(2) is None
    assert changed.new_line_for_old(3) == 3


def test_malicious_git_config_cannot_execute_or_touch_index(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, {"app.py": "one\n", ".gitattributes": "*.py diff=evil\n"})
    marker = tmp_path / "pwned"
    _git(repo, "config", "core.fsmonitor", f"touch {marker}")
    _git(repo, "config", "diff.external", f"touch {marker}")
    _git(repo, "config", "diff.evil.textconv", f"touch {marker}")
    _git(repo, "config", "core.pager", f"touch {marker}")
    (repo / "app.py").write_text("one\ntwo\n", encoding="utf-8")
    index = repo / ".git" / "index"
    index_before = index.stat().st_mtime_ns

    snapshot = read_git_diff(repo, "HEAD")

    assert not marker.exists()
    assert index.stat().st_mtime_ns == index_before
    assert snapshot.by_path("app.py") is not None


def test_invalid_base_ref_raises_config_error(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, {"app.py": "one\n"})

    with pytest.raises(ConfigError):
        read_git_diff(repo, "does-not-exist")


def test_option_like_base_ref_is_rejected(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, {"app.py": "one\n"})

    with pytest.raises(ConfigError):
        read_git_diff(repo, "--exec=evil")


def test_non_repository_raises_config_error(tmp_path: Path) -> None:
    folder = tmp_path / "plain"
    folder.mkdir()

    with pytest.raises(ConfigError):
        read_git_diff(folder, "HEAD")


def test_clean_filter_cannot_execute_during_diff(tmp_path: Path) -> None:
    repo = _make_repo(
        tmp_path,
        {"app.py": "one\n", ".gitattributes": "*.py filter=evil\n"},
    )
    marker = tmp_path / "clean-filter-ran"
    _git(repo, "config", "filter.evil.clean", f"touch {shlex.quote(str(marker))}")
    _git(repo, "config", "filter.evil.required", "true")
    (repo / "app.py").write_text("one\ntwo\n", encoding="utf-8")

    snapshot = read_git_diff(repo, "HEAD")

    assert not marker.exists()
    changed = snapshot.by_path("app.py")
    assert changed is not None
    assert [line.text for line in changed.added_lines] == ["two"]


def test_process_filter_cannot_execute_during_diff(tmp_path: Path) -> None:
    repo = _make_repo(
        tmp_path,
        {"README.md": "one\n", ".gitattributes": "*.md filter=proc\n"},
    )
    marker = tmp_path / "process-filter-ran"
    _git(repo, "config", "filter.proc.process", f"touch {shlex.quote(str(marker))}; cat")
    _git(repo, "config", "filter.proc.required", "true")
    (repo / "README.md").write_text("one\ntwo\n", encoding="utf-8")

    snapshot = read_git_diff(repo, "HEAD")

    assert not marker.exists()
    assert snapshot.by_path("README.md") is not None


def test_truncated_diff_drops_partial_final_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_repo(tmp_path, {"one.py": "old\n", "two.py": "old\n"})
    synthetic = (
        "diff --git a/one.py b/one.py\n"
        "--- a/one.py\n"
        "+++ b/one.py\n"
        "@@ -1 +1 @@\n"
        "-old\n"
        "+new\n"
        "diff --git a/two.py b/two.py\n"
        "--- a/two.py\n"
        "+++ b/two.py\n"
        "@@ -1 +1 @@\n"
        "-old\n"
        "+partial"
    )
    original = diff_module._run_git

    def fake_run_git(root, args, **kwargs):
        if args and args[0] == "diff":
            return diff_module._GitResult(
                returncode=0,
                stdout=synthetic.encode("utf-8"),
                stderr=b"",
                truncated=True,
            )
        return original(root, args, **kwargs)

    monkeypatch.setattr(diff_module, "_run_git", fake_run_git)

    snapshot = read_git_diff(repo, "HEAD")

    assert snapshot.by_path("one.py") is not None
    assert snapshot.by_path("two.py") is None
    assert snapshot.truncated is True
    assert any("truncated" in warning for warning in snapshot.warnings)


@pytest.mark.parametrize(
    "name",
    [
        'we"ird.py',
        "back\\slash.py",
        "tab\tname.py",
        "café.py",
        "newline\nname.py",
    ],
)
@pytest.mark.skipif(
    os.name == "nt",
    reason="Windows cannot create these names: a backslash is a separator and "
    'quote, tab and newline characters are illegal in a path',
)
def test_quoted_git_paths_are_decoded_and_loaded(tmp_path: Path, name: str) -> None:
    repo = _make_repo(tmp_path, {name: "before\n"})
    (repo / name).write_text("after\n", encoding="utf-8")

    snapshot = read_git_diff(repo, "HEAD")

    changed = snapshot.by_path(name)
    assert changed is not None
    assert changed.path == name
    assert changed.new_content == "after\n"
    assert [line.text for line in changed.added_lines] == ["after"]


def test_untracked_analysis_respects_aggregate_byte_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_repo(tmp_path, {"app.py": "print('ok')\n"})
    for name in ("a.py", "b.py", "c.py"):
        (repo / name).write_text("x" * 20 + "\n", encoding="utf-8")
    monkeypatch.setattr(diff_module, "MAX_UNTRACKED_BYTES", 32)

    snapshot = read_git_diff(repo, "HEAD")

    assert snapshot.truncated is True
    assert any("budget" in warning for warning in snapshot.warnings)
    assert len(snapshot.changed_files) == 1


def test_untracked_paths_respect_pathspec_scope(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, {"app.py": "one\n"})
    (repo / "app.py").write_text("one\ntwo\n", encoding="utf-8")
    (repo / "other.py").write_text("untracked\n", encoding="utf-8")

    snapshot = read_git_diff(repo, "HEAD", pathspec="app.py")

    assert snapshot.by_path("app.py") is not None
    assert snapshot.by_path("other.py") is None
