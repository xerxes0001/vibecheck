"""Tests for filtered, copy-only project staging (CORE-safe)."""

from __future__ import annotations

import os
from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import Any

import pytest

from vibecheck.staging import (
    MAX_FILE_BYTES,
    MAX_FILES,
    MAX_TOTAL_BYTES,
    StageError,
    StageResult,
    project_relative_from_stage,
    stage_project,
)


def _write(path: Path, data: str | bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, bytes):
        path.write_bytes(data)
    else:
        path.write_text(data, encoding="utf-8")
    return path


def _make_symlink(link: Path, target: Path) -> None:
    try:
        os.symlink(target, link, target_is_directory=target.is_dir())
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlinks not available here: {exc}")


def _make_fifo(path: Path) -> None:
    mkfifo = getattr(os, "mkfifo", None)
    if mkfifo is None or os.name == "nt":
        pytest.skip("named pipes are not available on this platform")
    try:
        mkfifo(path)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"named pipes are not available here: {exc}")


def _fake_secret() -> str:
    return "".join(["AKIA", "VIBE", "TEST", "FAKE", "0001"])


def _snapshot(root: Path) -> dict[str, bytes]:
    result: dict[str, bytes] = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            result[path.relative_to(root).as_posix()] = path.read_bytes()
    return result


def test_constants_and_stage_result_are_frozen() -> None:
    assert MAX_FILES == 2000
    assert MAX_TOTAL_BYTES == 100 * 1024 * 1024
    assert MAX_FILE_BYTES == 5 * 1024 * 1024

    result = StageResult(path=Path("/tmp/stage"), file_count=1, total_bytes=2)
    with pytest.raises(FrozenInstanceError):
        result.file_count = 2  # type: ignore[misc]


def test_stage_error_exposes_reason_code_and_safe_message() -> None:
    error = StageError("stage_unreadable", "Generic safe reason.")
    assert error.reason_code == "stage_unreadable"
    assert error.reason == "Generic safe reason."
    assert str(error) == "Generic safe reason."


def test_allowed_files_copied_exactly_with_nested_dotfiles_and_env(
    tmp_path: Path,
) -> None:
    project = tmp_path / "project"
    secret = _fake_secret()
    files: dict[str, bytes] = {
        "app.py": b"print('hello')\n",
        "pkg/sub/module.py": b"value = 1\n\x00\xffbinary-bytes\xfe\n",
        ".env": ("API_KEY=" + secret + "\n").encode("utf-8"),
        ".env.example": b"API_KEY=change-me\n",
        ".gitignore": b".env\n__pycache__/\n",
        "nested/.hidden": b"secret-ish dotfile kept\n",
        "nested/.env.local": b"MODE=dev\n",
        "empty.txt": b"",
        "gitleaks.toml": b"# non-dot name is still user content\n",
        "src/data.json": b'{"ok": true}\n',
    }
    for rel, data in files.items():
        _write(project / rel, data)
    before = _snapshot(project)
    destination = tmp_path / "stage"

    result = stage_project(project, destination)

    assert result.path == destination.resolve()
    assert result.path.is_absolute()
    assert result.file_count == len(files)
    assert result.total_bytes == sum(len(data) for data in files.values())
    for rel, data in files.items():
        staged = result.path / rel
        assert staged.is_file() and not staged.is_symlink()
        assert staged.read_bytes() == data
    assert _snapshot(project) == before

    # Copies are independent files, not hardlinks into the scanned project.
    (result.path / "app.py").write_bytes(b"changed copy\n")
    assert (project / "app.py").read_bytes() == files["app.py"]


def test_excluded_directories_are_skipped_at_every_depth(tmp_path: Path) -> None:
    project = tmp_path / "project"
    excluded_dirs = (
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "dist",
        "build",
        ".next",
        ".tox",
        ".eggs",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "htmlcov",
        "coverage",
        ".cache",
        ".nuxt",
        ".turbo",
        ".parcel-cache",
    )
    _write(project / "app.py", "x = 1\n")
    for name in excluded_dirs:
        _write(project / name / "hidden.txt", f"root {name}\n")
        _write(project / "src" / "vendor" / name / "nested.txt", f"nested {name}\n")
    _write(project / "src" / "keep.py", "y = 2\n")
    destination = tmp_path / "stage"

    result = stage_project(project, destination)

    assert result.file_count == 2
    assert result.total_bytes == len("x = 1\n") + len("y = 2\n")
    assert (result.path / "app.py").is_file()
    assert (result.path / "src" / "keep.py").is_file()
    for name in excluded_dirs:
        assert not (result.path / name).exists()
        assert not (result.path / "src" / "vendor" / name).exists()


def test_excluded_config_and_coverage_files_are_skipped_by_basename(
    tmp_path: Path,
) -> None:
    project = tmp_path / "project"
    excluded_files = (
        ".gitleaks.toml",
        ".gitleaksignore",
        ".semgrep.yml",
        ".semgrep.yaml",
        ".semgrepignore",
        ".coverage",
    )
    for name in excluded_files:
        _write(project / name, "root\n")
        _write(project / "nested" / name, "nested\n")
    _write(project / "app.py", "x = 1\n")
    _write(project / ".env", "A=1\n")
    _write(project / "nested" / ".env", "B=2\n")
    _write(project / "nested" / ".gitignore", ".env\n")
    destination = tmp_path / "stage"

    result = stage_project(project, destination)

    assert result.file_count == 4
    assert (result.path / "app.py").is_file()
    assert (result.path / ".env").is_file()
    assert (result.path / "nested" / ".env").is_file()
    assert (result.path / "nested" / ".gitignore").is_file()
    for name in excluded_files:
        assert not (result.path / name).exists()
        assert not (result.path / "nested" / name).exists()


def test_symlinks_to_files_and_dirs_are_not_followed_or_copied(
    tmp_path: Path,
) -> None:
    project = tmp_path / "project"
    outside = tmp_path / "outside"
    _write(project / "real.txt", b"inside\n")
    _write(project / "dir" / "keep.txt", b"kept\n")
    _write(outside / "secret.txt", b"outside secret\n")
    _make_symlink(project / "file-link.txt", outside / "secret.txt")
    _make_symlink(project / "dir-link", outside)
    _make_symlink(project / "internal-link.txt", project / "real.txt")
    _make_symlink(project / "broken-link", project / "does-not-exist")
    try:
        os.symlink("loop-link", project / "loop-link")
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlink loops not available here: {exc}")
    destination = tmp_path / "stage"

    result = stage_project(project, destination)

    assert result.file_count == 2
    assert result.total_bytes == len(b"inside\n") + len(b"kept\n")
    assert (result.path / "real.txt").read_bytes() == b"inside\n"
    assert (result.path / "dir" / "keep.txt").read_bytes() == b"kept\n"
    for name in (
        "file-link.txt",
        "dir-link",
        "internal-link.txt",
        "broken-link",
        "loop-link",
    ):
        assert not (result.path / name).exists()
        assert not (result.path / name).is_symlink()
    assert not (result.path / "dir" / "secret.txt").exists()


def test_zero_file_project_succeeds_with_empty_stage(tmp_path: Path) -> None:
    project = tmp_path / "empty-project"
    project.mkdir()
    destination = tmp_path / "stage"

    result = stage_project(project, destination)

    assert result.path == destination.resolve()
    assert result.path.is_dir()
    assert list(result.path.iterdir()) == []
    assert result.file_count == 0
    assert result.total_bytes == 0
    assert list(project.iterdir()) == []


def test_project_with_only_excluded_content_succeeds_zero_files(
    tmp_path: Path,
) -> None:
    project = tmp_path / "project"
    _write(project / ".git" / "config", "ignored\n")
    _write(project / "node_modules" / "pkg" / "index.js", "ignored\n")
    _write(project / ".gitleaks.toml", "ignored\n")
    destination = tmp_path / "stage"

    result = stage_project(project, destination)

    assert result.file_count == 0
    assert result.total_bytes == 0
    assert list(result.path.iterdir()) == []


def test_max_files_exceeded_cleans_destination_and_keeps_reason_safe(
    tmp_path: Path,
) -> None:
    project = tmp_path / "project"
    secret_name = "leak-" + _fake_secret() + ".txt"
    _write(project / "a.txt", "a\n")
    _write(project / "b.txt", "b\n")
    _write(project / secret_name, "c\n")
    destination = tmp_path / "stage"

    with pytest.raises(StageError) as excinfo:
        stage_project(project, destination, max_files=2)

    assert excinfo.value.reason_code == "stage_limit_exceeded"
    assert str(destination) not in excinfo.value.reason
    assert "b.txt" not in excinfo.value.reason
    assert secret_name not in excinfo.value.reason
    assert _fake_secret() not in excinfo.value.reason
    assert not destination.exists()


def test_max_files_zero_allows_zero_files_but_rejects_any_file(
    tmp_path: Path,
) -> None:
    empty_project = tmp_path / "empty"
    empty_project.mkdir()
    assert stage_project(empty_project, tmp_path / "stage-empty", max_files=0).file_count == 0

    project = tmp_path / "project"
    _write(project / "one.txt", "x")
    with pytest.raises(StageError) as excinfo:
        stage_project(project, tmp_path / "stage-one", max_files=0)
    assert excinfo.value.reason_code == "stage_limit_exceeded"
    assert not (tmp_path / "stage-one").exists()


def test_max_total_bytes_exceeded_cleans_destination(tmp_path: Path) -> None:
    project = tmp_path / "project"
    _write(project / "a.bin", b"1234")
    _write(project / "b.bin", b"5678")
    destination = tmp_path / "stage"

    with pytest.raises(StageError) as excinfo:
        stage_project(project, destination, max_total_bytes=7)

    assert excinfo.value.reason_code == "stage_limit_exceeded"
    assert "a.bin" not in excinfo.value.reason
    assert "b.bin" not in excinfo.value.reason
    assert str(tmp_path) not in excinfo.value.reason
    assert not destination.exists()


def test_max_file_bytes_exceeded_cleans_destination(tmp_path: Path) -> None:
    project = tmp_path / "project"
    _write(project / "small.txt", b"ok")
    _write(project / "large.txt", b"12345")
    destination = tmp_path / "stage"

    with pytest.raises(StageError) as excinfo:
        stage_project(project, destination, max_file_bytes=4)

    assert excinfo.value.reason_code == "stage_limit_exceeded"
    assert str(tmp_path) not in excinfo.value.reason
    assert "large.txt" not in excinfo.value.reason
    assert not destination.exists()


def test_exact_caps_are_allowed(tmp_path: Path) -> None:
    project = tmp_path / "project"
    _write(project / "a.txt", b"abc")
    _write(project / "b.txt", b"def")
    destination = tmp_path / "stage"

    result = stage_project(
        project,
        destination,
        max_files=2,
        max_total_bytes=6,
        max_file_bytes=3,
    )

    assert result.file_count == 2
    assert result.total_bytes == 6
    assert (result.path / "a.txt").read_bytes() == b"abc"
    assert (result.path / "b.txt").read_bytes() == b"def"


def test_unreadable_file_raises_safe_stage_error_and_removes_partial_stage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "project"
    secret = _fake_secret()
    _write(project / "a-good.txt", "ok\n")
    blocked = _write(project / ("z-" + secret + ".txt"), "blocked\n")
    destination = tmp_path / "stage"
    real_open = os.open

    def fake_open(path: Any, flags: int, mode: int = 0o777) -> int:
        if os.fspath(path) == os.fspath(blocked):
            raise PermissionError(f"simulated denial for {secret}")
        return real_open(path, flags, mode)

    with monkeypatch.context() as context:
        context.setattr(os, "open", fake_open)
        with pytest.raises(StageError) as excinfo:
            stage_project(project, destination)

    assert excinfo.value.reason_code == "stage_unreadable"
    assert str(tmp_path) not in excinfo.value.reason
    assert str(project) not in excinfo.value.reason
    assert "z-" not in excinfo.value.reason
    assert secret not in excinfo.value.reason
    assert not destination.exists()
    assert (project / "a-good.txt").is_file()


def test_unreadable_directory_raises_safe_stage_error_and_cleans_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "project"
    _write(project / "ok.txt", "ok")
    blocked_dir = project / "locked"
    _write(blocked_dir / "hidden.txt", "hidden")
    destination = tmp_path / "stage"
    real_scandir = os.scandir

    def fake_scandir(path: Any) -> Any:
        if Path(path) == blocked_dir:
            raise PermissionError("simulated directory denial")
        return real_scandir(path)

    with monkeypatch.context() as context:
        context.setattr(os, "scandir", fake_scandir)
        with pytest.raises(StageError) as excinfo:
            stage_project(project, destination)

    assert excinfo.value.reason_code == "stage_unreadable"
    assert "locked" not in excinfo.value.reason
    assert str(tmp_path) not in excinfo.value.reason
    assert not destination.exists()


def test_special_non_regular_file_is_skipped(tmp_path: Path) -> None:
    project = tmp_path / "project"
    _write(project / "regular.txt", b"regular")
    _make_fifo(project / "pipe.fifo")
    destination = tmp_path / "stage"

    result = stage_project(project, destination)

    assert result.file_count == 1
    assert result.total_bytes == len(b"regular")
    assert (result.path / "regular.txt").read_bytes() == b"regular"
    assert not (result.path / "pipe.fifo").exists()


def _expect_destination_unsafe(project: Path, destination: Path) -> StageError:
    with pytest.raises(StageError) as excinfo:
        stage_project(project, destination)
    error = excinfo.value
    assert error.reason_code == "stage_destination_unsafe"
    assert str(project) not in error.reason
    assert str(destination) not in error.reason
    assert _fake_secret() not in error.reason
    return error


def test_destination_inside_or_equal_to_project_is_rejected(tmp_path: Path) -> None:
    project = tmp_path / "project"
    _write(project / "app.py", "x = 1\n")
    before = _snapshot(project)

    _expect_destination_unsafe(project, project / "stage")
    _expect_destination_unsafe(project, project / "nested" / "stage")
    _expect_destination_unsafe(project, project)
    _expect_destination_unsafe(project, project / ".." / "project" / "stage")

    assert _snapshot(project) == before
    assert not (project / "stage").exists()
    assert not (project / "nested").exists()


def test_destination_existing_dir_or_file_is_rejected_and_untouched(
    tmp_path: Path,
) -> None:
    project = tmp_path / "project"
    _write(project / "app.py", "x = 1\n")
    existing_dir = tmp_path / "existing-stage"
    _write(existing_dir / "marker.txt", "keep me\n")
    existing_file = tmp_path / "existing-file"
    _write(existing_file, "keep file\n")

    _expect_destination_unsafe(project, existing_dir)
    _expect_destination_unsafe(project, existing_file)

    assert (existing_dir / "marker.txt").read_text(encoding="utf-8") == "keep me\n"
    assert existing_file.read_text(encoding="utf-8") == "keep file\n"


def test_destination_relative_nul_missing_parent_and_file_parent_are_rejected(
    tmp_path: Path,
) -> None:
    project = tmp_path / "project"
    _write(project / "app.py", "x = 1\n")

    relative = Path("vibecheck-relative-stage-should-not-exist")
    _expect_destination_unsafe(project, relative)
    assert not relative.exists()

    _expect_destination_unsafe(project, tmp_path / "bad\x00stage")

    missing_parent = tmp_path / "missing-parent" / "stage"
    _expect_destination_unsafe(project, missing_parent)
    assert not (tmp_path / "missing-parent").exists()

    parent_file = tmp_path / "plain-file"
    _write(parent_file, "not a directory\n")
    _expect_destination_unsafe(project, parent_file / "stage")


def test_destination_symlink_cases_are_rejected(tmp_path: Path) -> None:
    project = tmp_path / "project"
    _write(project / "app.py", "x = 1\n")
    outside = tmp_path / "outside"
    outside.mkdir()
    link_to_project = outside / "link-to-project"
    _make_symlink(link_to_project, project)

    _expect_destination_unsafe(project, link_to_project / "stage")
    assert not (project / "stage").exists()

    broken_link = outside / "broken-destination"
    _make_symlink(broken_link, outside / "does-not-exist")
    _expect_destination_unsafe(project, broken_link)
    assert broken_link.is_symlink()


def test_invalid_project_root_is_rejected_as_unsafe_destination(
    tmp_path: Path,
) -> None:
    missing_root = tmp_path / "missing-project"
    file_root = _write(tmp_path / "project-file", "not a dir\n")
    destination = tmp_path / "stage"

    with pytest.raises(StageError) as missing_exc:
        stage_project(missing_root, destination)
    assert missing_exc.value.reason_code == "stage_destination_unsafe"
    assert not destination.exists()

    with pytest.raises(StageError) as file_exc:
        stage_project(file_root, destination)
    assert file_exc.value.reason_code == "stage_destination_unsafe"
    assert not destination.exists()


def test_project_root_symlink_resolves_and_stages(tmp_path: Path) -> None:
    real_project = tmp_path / "real-project"
    _write(real_project / "app.py", "x = 1\n")
    link = tmp_path / "linked-project"
    _make_symlink(link, real_project)
    destination = tmp_path / "stage"

    result = stage_project(link, destination)

    assert result.file_count == 1
    assert (result.path / "app.py").read_text(encoding="utf-8") == "x = 1\n"
    assert _expect_destination_unsafe(real_project, real_project / "stage") is not None


def _staged_project_for_mapping(tmp_path: Path, name: str = "stage-root") -> Path:
    project = tmp_path / "project"
    _write(project / "app.py", "x = 1\n")
    _write(project / "pkg" / "sub" / "mod.py", "y = 2\n")
    stage = tmp_path / name
    stage_project(project, stage)
    return stage


def test_project_relative_from_stage_accepts_absolute_and_relative_paths(
    tmp_path: Path,
) -> None:
    stage = _staged_project_for_mapping(tmp_path)

    assert project_relative_from_stage(stage, str(stage / "app.py")) == "app.py"
    assert project_relative_from_stage(stage, stage / "app.py") == "app.py"
    assert project_relative_from_stage(stage, str(stage / "pkg" / "sub" / "mod.py")) == (
        "pkg/sub/mod.py"
    )
    assert project_relative_from_stage(stage, "app.py") == "app.py"
    assert project_relative_from_stage(stage, "pkg/sub/mod.py") == "pkg/sub/mod.py"
    assert project_relative_from_stage(stage, "pkg\\sub\\mod.py") == "pkg/sub/mod.py"
    assert project_relative_from_stage(stage, "./app.py") == "app.py"
    assert project_relative_from_stage(stage, "pkg//sub/./mod.py") == "pkg/sub/mod.py"

    returned = project_relative_from_stage(stage, str(stage / "app.py"))
    assert returned is not None
    assert not returned.startswith("/")
    assert str(stage) not in returned


def test_project_relative_from_stage_rejects_unsafe_and_malformed_values(
    tmp_path: Path,
) -> None:
    stage = _staged_project_for_mapping(tmp_path)
    outside = _write(tmp_path / "outside.txt", "outside\n")
    bad_values: list[object] = [
        None,
        123,
        b"app.py",
        ["app.py"],
        {"path": "app.py"},
        "",
        "app.py\x00",
        ".",
        "./",
        "..",
        "../outside.txt",
        "pkg/../../outside.txt",
        "pkg/../app.py",
        "..\\outside.txt",
        str(outside),
        str(stage),
        "/etc/passwd",
        "C:\\Windows\\win.ini",
        "C:app.py",
        "C:/Windows/win.ini",
        "//server/share/app.py",
        "\\\\server\\share\\app.py",
        str(stage / "pkg" / ".." / "app.py"),
    ]
    for value in bad_values:
        assert project_relative_from_stage(stage, value) is None, repr(value)


def test_project_relative_from_stage_rejects_invalid_stage_root(tmp_path: Path) -> None:
    stage = _staged_project_for_mapping(tmp_path)
    file_path = _write(tmp_path / "not-a-stage", "x")

    assert project_relative_from_stage(tmp_path / "missing-stage", "app.py") is None
    assert project_relative_from_stage(file_path, "app.py") is None
    assert project_relative_from_stage(tmp_path / "missing-stage", str(stage / "app.py")) is None


def test_project_relative_from_stage_rejects_symlinks(tmp_path: Path) -> None:
    stage = tmp_path / "stage-symlinks"
    stage.mkdir()
    _write(stage / "app.py", "safe\n")
    outside = tmp_path / "outside"
    _write(outside / "secret.txt", "secret\n")
    _make_symlink(stage / "link-out.txt", outside / "secret.txt")
    _make_symlink(stage / "link-in.txt", stage / "app.py")
    _make_symlink(stage / "link-dir", outside)
    _make_symlink(stage / "broken-link", stage / "missing.txt")

    assert project_relative_from_stage(stage, "app.py") == "app.py"
    assert project_relative_from_stage(stage, str(stage / "app.py")) == "app.py"
    for value in (
        "link-out.txt",
        str(stage / "link-out.txt"),
        "link-in.txt",
        str(stage / "link-in.txt"),
        "link-dir/secret.txt",
        str(stage / "link-dir" / "secret.txt"),
        "broken-link",
        str(stage / "broken-link"),
    ):
        assert project_relative_from_stage(stage, value) is None, value


def test_project_relative_from_stage_handles_stage_basename_prefix_only_when_staged(
    tmp_path: Path,
) -> None:
    stage = _staged_project_for_mapping(tmp_path, name="stage-root")
    _write(stage / "stage-root" / "nested.py", "real nested project file\n")

    assert project_relative_from_stage(stage, "stage-root/app.py") == "app.py"
    assert project_relative_from_stage(stage, "stage-root/pkg/sub/mod.py") == ("pkg/sub/mod.py")
    assert project_relative_from_stage(stage, "stage-root/nested.py") == ("stage-root/nested.py")
    assert project_relative_from_stage(stage, "stage-root/missing.py") is None
    assert project_relative_from_stage(stage, f"{stage.name}\\app.py") == "app.py"
