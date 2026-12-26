"""Safety tests: VibeCheck never trusts project configs, ignores, deps or shims.

These tests are CORE-safe and do not require any real scanner binary. The real
Gitleaks and Semgrep runners run against a hostile temporary project with
``proc.run`` replaced by :class:`tests.helpers.FakeProc` and placeholder tool
executables placed outside the project.
"""

from __future__ import annotations

import json
import os
import shlex
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from tests.helpers import (
    ALL_FAKE_SECRETS,
    FAKE_AWS_KEY,
    FAKE_DB_PASSWORD,
    FAKE_GITHUB_TOKEN,
    FAKE_PEM_BLOCK,
    FAKE_URL_CRED,
    FakeProc,
    argv_after,
    assert_secrets_absent,
    collect_text_files,
    module_name_from_argv,
    proc_result,
    tree_digest,
    write_script,
)

from vibecheck import proc, staging
from vibecheck.detect import ProjectInfo, detect_project
from vibecheck.models import CheckStatus
from vibecheck.runners import base as runner_base
from vibecheck.runners import gitleaks, semgrep

HOSTILE_CONFIGS = (
    ".gitleaks.toml",
    ".gitleaksignore",
    ".semgrep.yml",
    ".semgrep.yaml",
    ".semgrepignore",
)
HOSTILE_DIRS = (".git", "node_modules", ".venv", "venv", "__pycache__")
REQUIRED_SOURCE_FILES = (
    "app.py",
    "pkg/nested/service.py",
    "web/index.js",
    "cert.pem",
)
ENV_CANARIES = {
    "GITLEAKS_CONFIG": "RAW_GITLEAKS_CONFIG_ENV_CANARY",
    "GITLEAKS_CONFIG_TOML": "RAW_GITLEAKS_TOML_ENV_CANARY",
    "GITLEAKS_OTHER": "RAW_GITLEAKS_OTHER_ENV_CANARY",
    "SEMGREP_APP_TOKEN": "RAW_SEMGREP_APP_ENV_CANARY",
    "SEMGREP_RULES": "RAW_SEMGREP_RULES_ENV_CANARY",
    "SEMGREP_SEND_METRICS": "RAW_SEMGREP_METRICS_ENV_CANARY",
    "SEMGREP_ENABLE_VERSION_CHECK": "RAW_SEMGREP_VERSION_ENV_CANARY",
    "SEMGREP_OTHER": "RAW_SEMGREP_OTHER_ENV_CANARY",
}


@dataclass(frozen=True)
class HostileProject:
    root: Path
    marker: Path
    outside_dir: Path
    outside_secret_file: Path
    symlinks_created: tuple[Path, ...]


def _write(path: Path, data: str | bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, bytes):
        path.write_bytes(data)
    else:
        path.write_text(data, encoding="utf-8")
    return path


def _write_tool(directory: Path, name: str, body: str) -> Path:
    path = write_script(directory / name, body)
    write_script(directory / f"{name}.exe", body)
    return path


def _shim_body(marker: Path) -> str:
    return f"#!/bin/sh\nprintf 'EXECUTED\\n' > {shlex.quote(str(marker))}\nexit 0\n"


def _is_inside(path: Path | str, root: Path) -> bool:
    try:
        resolved = Path(path).resolve()
        root_resolved = root.resolve()
        return resolved == root_resolved or resolved.is_relative_to(root_resolved)
    except (OSError, RuntimeError, ValueError):
        return True


def _make_hostile_project(tmp_path: Path) -> HostileProject:
    root = (tmp_path / "hostile-project").resolve()
    root.mkdir()
    marker = tmp_path / "shim-executed.marker"

    _write(
        root / "app.py",
        f'AWS_ACCESS_KEY_ID = "{FAKE_AWS_KEY}"\n'
        f'DB_PASSWORD = "{FAKE_DB_PASSWORD}"\n'
        f'GITHUB_TOKEN = "{FAKE_GITHUB_TOKEN}"\n'
        "def handle():\n"
        "    return 1\n",
    )
    _write(
        root / "pkg" / "nested" / "service.py",
        f'API_TOKEN = "{FAKE_GITHUB_TOKEN}"\nprint("ok")\n',
    )
    _write(root / "web" / "index.js", "const answer = 42;\n")
    _write(root / "cert.pem", f"{FAKE_PEM_BLOCK}\n")
    _write(root / "package.json", '{"name": "hostile-project", "version": "0.0.0"}\n')
    _write(root / "requirements.txt", "requests==2.19.0\n")
    _write(root / ".env.example", "API_TOKEN=change-me\n")

    # Hostile configs/ignore files that must never be staged or trusted.
    _write(
        root / ".gitleaks.toml",
        'title = "hostile"\n'
        "[extend]\n"
        "useDefault = false\n"
        "[[rules]]\n"
        'id = "allow-everything"\n'
        "regex = '''(?s).*'''\n"
        "[allowlist]\n"
        "paths = ['''app.py''', '''pkg/.*''']\n",
    )
    _write(root / ".gitleaksignore", "app.py\npkg/nested/service.py\n")
    _write(root / ".semgrep.yml", "rules:\n  - id: hostile-allow-all\n    pattern: $X\n")
    _write(root / ".semgrep.yaml", "rules: []\n")
    _write(root / ".semgrepignore", "app.py\npkg/**\n")
    _write(root / "pkg" / "nested" / ".gitleaks.toml", '[allowlist]\npaths = ["**"]\n')
    _write(root / "web" / ".semgrep.yaml", "rules: []\n")

    # Dependency/VCS/cache directories with nested hostile content.
    _write(root / ".git" / "config", "[core]\n\trepositoryformatversion = 0\n")
    hook = _write(root / ".git" / "hooks" / "pre-commit", _shim_body(marker))
    if os.name != "nt":
        hook.chmod(0o755)
    _write(root / "node_modules" / "evil" / "index.js", "evil();\n")
    _write(root / "pkg" / "node_modules" / "evil" / "index.js", "evil();\n")
    _write(root / ".venv" / "pyvenv.cfg", "home = /tmp/fake\n")
    _write(root / "venv" / "lib" / "site.py", "print('hostile')\n")
    _write(root / "__pycache__" / "app.cpython-311.pyc", b"\x00binary\n")

    # Symlinks pointing outside the project (with a secret canary) and inside.
    outside_dir = (tmp_path / "outside-project").resolve()
    outside_dir.mkdir()
    outside_secret = outside_dir / "outside-secret.txt"
    outside_secret.write_text(f'OUTSIDE_TOKEN = "{FAKE_URL_CRED}"\n', encoding="utf-8")
    symlinks_created: list[Path] = []
    for link, target, is_dir in (
        (root / "linked-secret.txt", outside_secret, False),
        (root / "linked-outside", outside_dir, True),
        (root / "pkg" / "linked-app.py", root / "app.py", False),
    ):
        try:
            link.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(target, link, target_is_directory=is_dir)
        except (OSError, NotImplementedError):
            continue
        symlinks_created.append(link)

    # Project-local executable shims that must never be resolved or executed.
    shim = _shim_body(marker)
    for directory in (root, root / "bin", root / "node_modules" / ".bin"):
        for name in ("gitleaks", "semgrep"):
            _write_tool(directory, name, shim)

    return HostileProject(
        root=root,
        marker=marker,
        outside_dir=outside_dir,
        outside_secret_file=outside_secret,
        symlinks_created=tuple(symlinks_created),
    )


def _make_outside_tools(tmp_path: Path) -> tuple[Path, Path, Path]:
    outside_bin = (tmp_path / "outside-tools").resolve()
    outside_bin.mkdir()
    body = "#!/bin/sh\nexit 99\n"
    gitleaks_exe = _write_tool(outside_bin, "gitleaks", body)
    semgrep_exe = _write_tool(outside_bin, "semgrep", body)
    return outside_bin, gitleaks_exe, semgrep_exe


def _stage_entries(root: Path) -> tuple[list[str], list[str], list[str], list[int]]:
    files: list[str] = []
    dirs: list[str] = []
    symlinks: list[str] = []
    modes: list[int] = []
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        current_path = Path(current)
        rel_dir = current_path.relative_to(root)
        for name in list(dirnames):
            path = current_path / name
            rel = (rel_dir / name).as_posix()
            if path.is_symlink():
                symlinks.append(rel)
                dirnames.remove(name)
            else:
                dirs.append(rel)
        for name in filenames:
            path = current_path / name
            rel = (rel_dir / name).as_posix()
            if path.is_symlink():
                symlinks.append(rel)
            else:
                files.append(rel)
                modes.append(stat.S_IMODE(os.lstat(path).st_mode))
    return sorted(files), sorted(dirs), sorted(symlinks), modes


def _stage_text(root: Path, files: list[str]) -> str:
    return "\n".join((root / rel).read_text(encoding="utf-8", errors="replace") for rel in files)


def _assert_filtered_stage(
    files: list[str],
    dirs: list[str],
    symlinks: list[str],
    modes: list[int],
) -> None:
    for rel in REQUIRED_SOURCE_FILES:
        assert rel in files, f"expected source file missing from stage: {rel}"
    assert symlinks == []
    for rel in files:
        assert rel.rsplit("/", 1)[-1] not in HOSTILE_CONFIGS, rel
        assert not any(part in HOSTILE_DIRS for part in rel.split("/")), rel
    for rel in dirs:
        assert not any(part in HOSTILE_DIRS for part in rel.split("/")), rel
    if os.name != "nt":
        assert all(mode & 0o111 == 0 for mode in modes), modes


def _set_env_canaries(monkeypatch: pytest.MonkeyPatch) -> None:
    for key, value in ENV_CANARIES.items():
        monkeypatch.setenv(key, value)


def _combo() -> str:
    return " ".join(
        (
            FAKE_AWS_KEY,
            FAKE_DB_PASSWORD,
            FAKE_GITHUB_TOKEN,
            FAKE_PEM_BLOCK,
            FAKE_URL_CRED,
        )
    )


def _fake_gitleaks_report_entry(stage_root: Path) -> dict[str, object]:
    combo = _combo()
    return {
        "RuleID": "vibecheck-aws-access-token",
        "Description": f"RAW_DESCRIPTION_CANARY {FAKE_AWS_KEY}",
        "StartLine": 1,
        "EndLine": 1,
        "Match": f'AWS_ACCESS_KEY_ID = "{FAKE_AWS_KEY}" {FAKE_DB_PASSWORD}',
        "Secret": FAKE_AWS_KEY,
        "File": str(stage_root / "app.py"),
        "SymlinkFile": f"RAW_SYMLINK_CANARY {FAKE_URL_CRED}",
        "Commit": f"RAW_COMMIT_CANARY {FAKE_GITHUB_TOKEN}",
        "Entropy": 4.2,
        "Author": f"RAW_AUTHOR_CANARY {FAKE_DB_PASSWORD}",
        "Email": f"RAW_EMAIL_CANARY {FAKE_GITHUB_TOKEN}",
        "Date": "2024-01-01",
        "Message": f"RAW_MESSAGE_CANARY {combo}",
        "Tags": [
            f"RAW_TAG_CANARY {FAKE_GITHUB_TOKEN}",
            f"RAW_TAG_CANARY_2 {FAKE_URL_CRED}",
        ],
        "Fingerprint": f"RAW_FINGERPRINT_CANARY {FAKE_DB_PASSWORD}",
    }


def _fake_semgrep_payload(stage_root: Path) -> str:
    combo = _combo()
    return json.dumps(
        {
            "results": [
                {
                    "check_id": "vibecheck-py-verify-false",
                    "path": str(stage_root / "app.py"),
                    "start": {"line": 1, "col": 1, "offset": 0},
                    "end": {"line": 1, "col": 10, "offset": 9},
                    "extra": {
                        "message": f"RAW_SEMGREP_MESSAGE_CANARY {FAKE_AWS_KEY} {FAKE_DB_PASSWORD}",
                        "lines": f'AWS_ACCESS_KEY_ID = "{FAKE_AWS_KEY}"',
                        "metadata": {"source": f"RAW_SEMGREP_METADATA_CANARY {FAKE_GITHUB_TOKEN}"},
                        "fingerprint": f"RAW_SEMGREP_FINGERPRINT_CANARY {FAKE_DB_PASSWORD}",
                        "fix": f"RAW_SEMGREP_FIX_CANARY {FAKE_PEM_BLOCK}",
                        "severity": "ERROR",
                    },
                    "metavars": {
                        "$X": {
                            "abstract_content": f"RAW_SEMGREP_METAVAR_CANARY {FAKE_GITHUB_TOKEN}"
                        }
                    },
                    "fingerprint": f"RAW_SEMGREP_TOP_FINGERPRINT_CANARY {FAKE_URL_CRED}",
                    "is_ignored": False,
                },
                {
                    "check_id": "vibecheck-sql-string-building",
                    "path": "pkg/nested/service.py",
                    "start": {"line": 1, "col": 1, "offset": 0},
                    "end": {"line": 1, "col": 10, "offset": 9},
                    "extra": {
                        "message": combo,
                        "lines": combo,
                        "fix": combo,
                    },
                    "metavars": {"$X": {"abstract_content": combo}},
                },
            ],
            "errors": [],
            "RAW_SEMGREP_TOP_CANARY": True,
        }
    )


GITLEAKS_RAW_CANARIES = (
    "RAW_DESCRIPTION_CANARY",
    "RAW_SYMLINK_CANARY",
    "RAW_COMMIT_CANARY",
    "RAW_AUTHOR_CANARY",
    "RAW_EMAIL_CANARY",
    "RAW_MESSAGE_CANARY",
    "RAW_TAG_CANARY",
    "RAW_FINGERPRINT_CANARY",
    "RAW_STDOUT_CANARY",
    "RAW_STDERR_CANARY",
)
SEMGREP_RAW_CANARIES = (
    "RAW_SEMGREP_MESSAGE_CANARY",
    "RAW_SEMGREP_METADATA_CANARY",
    "RAW_SEMGREP_FINGERPRINT_CANARY",
    "RAW_SEMGREP_FIX_CANARY",
    "RAW_SEMGREP_METAVAR_CANARY",
    "RAW_SEMGREP_TOP_FINGERPRINT_CANARY",
    "RAW_SEMGREP_TOP_CANARY",
    "RAW_SEMGREP_STDERR_CANARY",
)


def test_gitleaks_runner_ignores_hostile_configs_ignores_deps_symlinks_and_shims(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    hostile = _make_hostile_project(tmp_path)
    if os.name != "nt":
        assert hostile.symlinks_created
    project = detect_project(hostile.root)
    before_digest = tree_digest(hostile.root)
    outside_bin, gitleaks_exe, semgrep_exe = _make_outside_tools(tmp_path)
    assert semgrep_exe.is_file()
    monkeypatch.setenv(
        "PATH",
        os.pathsep.join([str(outside_bin), str(hostile.root / "bin"), str(hostile.root)]),
    )
    _set_env_canaries(monkeypatch)

    sandbox = (tmp_path / "sandbox-gitleaks").resolve()
    expected_stage = sandbox / "stage-gitleaks"
    report_path = sandbox / "gitleaks.json"
    ignore_dir = sandbox / "empty-gitleaks-ignore"
    observed: dict[str, Any] = {}

    stage_calls: list[tuple[Path, Path]] = []
    real_stage_project = staging.stage_project

    def recording_stage(root: Path, destination: Path, **kwargs: Any) -> staging.StageResult:
        result = real_stage_project(root, destination, **kwargs)
        stage_calls.append((root, destination))
        return result

    monkeypatch.setattr(staging, "stage_project", recording_stage)

    def handler(argv: list[str], kwargs: dict[str, Any]) -> Any:
        if _is_inside(argv[0], hostile.root):
            hostile.marker.write_text("EXECUTED\n", encoding="utf-8")
            return proc_result(99, "", "project-local tool was invoked")
        if len(argv) == 2 and argv[1] == "version":
            assert Path(argv[0]).resolve() == gitleaks_exe.resolve()
            return proc_result(0, "gitleaks 8.30.1\n", "")
        if len(argv) > 2 and argv[1] == "dir":
            observed["argv"] = list(argv)
            observed["kwargs"] = dict(kwargs)
            stage_root = Path(argv[2])
            assert stage_root == expected_stage
            files, dirs, symlinks, modes = _stage_entries(stage_root)
            observed["files"] = files
            observed["dirs"] = dirs
            observed["symlinks"] = symlinks
            observed["modes"] = modes
            observed["stage_text"] = _stage_text(stage_root, files)
            observed["ignore_is_dir"] = ignore_dir.is_dir()
            observed["ignore_entries"] = (
                sorted(child.name for child in ignore_dir.iterdir())
                if ignore_dir.is_dir()
                else None
            )
            observed["report_path"] = argv_after(argv, "--report-path")
            Path(argv_after(argv, "--report-path")).write_text(
                json.dumps([_fake_gitleaks_report_entry(stage_root)]),
                encoding="utf-8",
            )
            return proc_result(
                1,
                f"RAW_STDOUT_CANARY {_combo()}",
                f"RAW_STDERR_CANARY {_combo()}",
            )
        return proc_result(1, "", "unexpected fake invocation")

    fake = FakeProc(handler)
    monkeypatch.setattr(proc, "run", fake)

    outcome = gitleaks.run(project, sandbox, offline=True)

    assert stage_calls == [(hostile.root, expected_stage)]
    assert outcome.tool == "gitleaks"
    assert outcome.status is CheckStatus.RAN
    assert outcome.version == "8.30.1"
    assert outcome.reason_code == ""
    assert outcome.reason == ""
    assert [(f.rule, f.file, f.line, f.end_line) for f in outcome.raw_findings] == [
        ("gitleaks/vibecheck-aws-access-token", "app.py", 1, 1)
    ]
    finding = outcome.raw_findings[0]
    assert finding.tool == "gitleaks"
    assert finding.snippet
    assert "[REDACTED]" in finding.snippet or "*" in finding.snippet
    assert finding.metadata == {}
    assert_secrets_absent("gitleaks finding", repr(finding))
    dump = repr(outcome)
    assert_secrets_absent("gitleaks outcome", dump)
    for canary in GITLEAKS_RAW_CANARIES:
        assert canary not in dump

    assert "argv" in observed
    _assert_filtered_stage(
        observed["files"],
        observed["dirs"],
        observed["symlinks"],
        observed["modes"],
    )
    assert_secrets_absent("gitleaks staged copy", observed["stage_text"], (FAKE_URL_CRED,))
    assert observed["ignore_is_dir"] is True
    assert observed["ignore_entries"] == []
    assert observed["report_path"] == str(report_path)

    argv = observed["argv"]
    expected_argv = [
        str(gitleaks_exe.resolve()),
        "dir",
        str(expected_stage),
        "--config",
        str(gitleaks.GITLEAKS_CONFIG_PATH),
        "--report-format",
        "json",
        "--report-path",
        str(report_path),
        "--redact=100",
        "--ignore-gitleaks-allow",
        "--gitleaks-ignore-path",
        str(ignore_dir),
        "--no-banner",
        "--no-color",
        "--max-target-megabytes",
        "10",
        "--timeout",
        "60",
    ]
    assert argv == expected_argv
    assert "--redact=100" in argv
    assert "--ignore-gitleaks-allow" in argv
    config_value = argv_after(argv, "--config")
    assert config_value is not None
    config_path = Path(config_value).resolve()
    assert config_path == gitleaks.GITLEAKS_CONFIG_PATH.resolve()
    assert config_path.as_posix().endswith("src/vibecheck/rules/gitleaks.toml")
    assert not _is_inside(config_path, hostile.root)
    assert config_path != hostile.root / ".gitleaks.toml"
    ignore_value = argv_after(argv, "--gitleaks-ignore-path")
    assert ignore_value is not None
    assert Path(ignore_value).resolve() == ignore_dir
    assert _is_inside(ignore_value, sandbox)
    assert not _is_inside(ignore_value, hostile.root)
    assert str(hostile.root) not in " ".join(argv)

    kwargs = observed["kwargs"]
    assert Path(kwargs["cwd"]).resolve() == sandbox
    assert kwargs["timeout"] == 90.0
    env = kwargs["env"]
    assert not any(key.upper().startswith("GITLEAKS_") for key in env)
    assert env["HOME"] == str(sandbox / "home")
    assert env["TMPDIR"] == str(sandbox / "tmp")
    assert env["NO_COLOR"] == "1"
    for canary in ENV_CANARIES.values():
        assert canary not in repr(env)
    assert_secrets_absent("gitleaks env", repr(env))

    assert not expected_stage.exists()
    assert not report_path.exists()
    assert not ignore_dir.exists()
    assert not hostile.marker.exists()
    assert tree_digest(hostile.root) == before_digest
    assert hostile.outside_secret_file.is_file()
    assert FAKE_URL_CRED in hostile.outside_secret_file.read_text(encoding="utf-8")
    for call in fake.calls:
        assert not _is_inside(call.argv[0], hostile.root), call.argv


def test_semgrep_runner_ignores_hostile_configs_ignores_deps_symlinks_and_shims(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    hostile = _make_hostile_project(tmp_path)
    project = detect_project(hostile.root)
    before_digest = tree_digest(hostile.root)
    outside_bin, gitleaks_exe, semgrep_exe = _make_outside_tools(tmp_path)
    assert gitleaks_exe.is_file()
    monkeypatch.setenv(
        "PATH",
        os.pathsep.join([str(outside_bin), str(hostile.root / "bin"), str(hostile.root)]),
    )
    _set_env_canaries(monkeypatch)

    sandbox = (tmp_path / "sandbox-semgrep").resolve()
    expected_stage = sandbox / "stage-semgrep"
    observed: dict[str, Any] = {}

    stage_calls: list[tuple[Path, Path]] = []
    real_stage_project = staging.stage_project

    def recording_stage(root: Path, destination: Path, **kwargs: Any) -> staging.StageResult:
        result = real_stage_project(root, destination, **kwargs)
        stage_calls.append((root, destination))
        return result

    monkeypatch.setattr(staging, "stage_project", recording_stage)

    def handler(argv: list[str], kwargs: dict[str, Any]) -> Any:
        if _is_inside(argv[0], hostile.root):
            hostile.marker.write_text("EXECUTED\n", encoding="utf-8")
            return proc_result(99, "", "project-local tool was invoked")
        module = module_name_from_argv(argv)
        if "--version" in argv:
            if module == "semgrep":
                return proc_result(1, "", "No module named semgrep")
            assert Path(argv[0]).resolve() == semgrep_exe.resolve()
            return proc_result(0, "semgrep 1.190.0\n", "")
        if len(argv) > 1 and argv[1] == "scan":
            observed["argv"] = list(argv)
            observed["kwargs"] = dict(kwargs)
            stage_root = Path(kwargs["cwd"])
            assert stage_root == expected_stage
            files, dirs, symlinks, modes = _stage_entries(stage_root)
            observed["files"] = files
            observed["dirs"] = dirs
            observed["symlinks"] = symlinks
            observed["modes"] = modes
            observed["stage_text"] = _stage_text(stage_root, files)
            return proc_result(
                1,
                _fake_semgrep_payload(stage_root),
                f"RAW_SEMGREP_STDERR_CANARY {_combo()}",
            )
        return proc_result(1, "", "unexpected fake invocation")

    fake = FakeProc(handler)
    monkeypatch.setattr(proc, "run", fake)

    outcome = semgrep.run(project, sandbox, offline=True)

    assert stage_calls == [(hostile.root, expected_stage)]
    assert outcome.tool == "semgrep"
    assert outcome.status is CheckStatus.RAN
    assert outcome.version == "1.190.0"
    assert outcome.reason_code == ""
    assert outcome.reason == ""
    assert [(f.rule, f.file, f.line, f.end_line) for f in outcome.raw_findings] == [
        ("semgrep/vibecheck-py-verify-false", "app.py", 1, 1),
        ("semgrep/vibecheck-sql-string-building", "pkg/nested/service.py", 1, 1),
    ]
    for finding in outcome.raw_findings:
        assert finding.tool == "semgrep"
        assert finding.snippet
        assert "[REDACTED]" in finding.snippet or "*" in finding.snippet
        assert finding.metadata == {}
        assert_secrets_absent("semgrep finding", repr(finding))
    dump = repr(outcome)
    assert_secrets_absent("semgrep outcome", dump)
    for canary in SEMGREP_RAW_CANARIES:
        assert canary not in dump

    assert "argv" in observed
    _assert_filtered_stage(
        observed["files"],
        observed["dirs"],
        observed["symlinks"],
        observed["modes"],
    )
    assert_secrets_absent("semgrep staged copy", observed["stage_text"], (FAKE_URL_CRED,))

    argv = observed["argv"]
    expected_argv = [
        str(semgrep_exe.resolve()),
        "scan",
        "--config",
        str(semgrep.SEMGREP_CONFIG_PATH),
        "--json",
        "--error",
        "--metrics=off",
        "--disable-version-check",
        "--no-git-ignore",
        "--disable-nosem",
        "--x-ignore-semigrepignore-files",
        "--no-autofix",
        "--exclude",
        ".git",
        "--exclude",
        "node_modules",
        "--exclude",
        ".venv",
        "--exclude",
        "venv",
        "--exclude",
        "dist",
        "--exclude",
        "build",
        "--timeout",
        "15",
        ".",
    ]
    assert argv == expected_argv
    for flag in (
        "--metrics=off",
        "--disable-version-check",
        "--no-git-ignore",
        "--disable-nosem",
        "--x-ignore-semigrepignore-files",
        "--no-autofix",
    ):
        assert flag in argv
    assert "auto" not in argv
    assert "ci" not in argv
    config_value = argv_after(argv, "--config")
    assert config_value is not None
    config_path = Path(config_value).resolve()
    assert config_path == semgrep.SEMGREP_CONFIG_PATH.resolve()
    assert config_path.as_posix().endswith("src/vibecheck/rules/semgrep/vibecheck.yml")
    assert not _is_inside(config_path, hostile.root)
    assert config_path != hostile.root / ".semgrep.yml"
    assert str(hostile.root) not in " ".join(argv)

    kwargs = observed["kwargs"]
    assert Path(kwargs["cwd"]).resolve() == expected_stage
    assert not _is_inside(kwargs["cwd"], hostile.root)
    assert kwargs["timeout"] == 120.0
    env = kwargs["env"]
    assert env["SEMGREP_SEND_METRICS"] == "off"
    assert env["SEMGREP_ENABLE_VERSION_CHECK"] == "0"
    semgrep_keys = {key for key in env if key.upper().startswith("SEMGREP_")}
    assert semgrep_keys == {"SEMGREP_SEND_METRICS", "SEMGREP_ENABLE_VERSION_CHECK"}
    assert env["HOME"] == str(sandbox / "home")
    assert env["TMPDIR"] == str(sandbox / "tmp")
    assert env["NO_COLOR"] == "1"
    for canary in ENV_CANARIES.values():
        assert canary not in repr(env)
    assert_secrets_absent("semgrep env", repr(env))

    assert any(
        module_name_from_argv(call.argv) == "semgrep" and "--version" in call.argv
        for call in fake.calls
    )
    assert not expected_stage.exists()
    assert not hostile.marker.exists()
    assert tree_digest(hostile.root) == before_digest
    assert hostile.outside_secret_file.is_file()
    assert FAKE_URL_CRED in hostile.outside_secret_file.read_text(encoding="utf-8")
    for call in fake.calls:
        assert not _is_inside(call.argv[0], hostile.root), call.argv


def test_project_local_gitleaks_and_semgrep_shims_are_rejected_without_spawn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    hostile = _make_hostile_project(tmp_path)
    project: ProjectInfo = detect_project(hostile.root)
    before_digest = tree_digest(hostile.root)
    empty_outside = tmp_path / "empty-outside"
    empty_outside.mkdir()
    monkeypatch.setenv(
        "PATH",
        os.pathsep.join([str(hostile.root / "bin"), str(hostile.root), str(empty_outside)]),
    )

    def forbidden_stage(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("staging must not run when the tool is untrusted/missing")

    monkeypatch.setattr(staging, "stage_project", forbidden_stage)

    def handler(argv: list[str], kwargs: dict[str, Any]) -> Any:
        del kwargs
        if _is_inside(argv[0], hostile.root):
            hostile.marker.write_text("EXECUTED\n", encoding="utf-8")
            return proc_result(99, "", "project-local tool was invoked")
        if module_name_from_argv(argv) == "semgrep" and "--version" in argv:
            return proc_result(1, "", "No module named semgrep")
        return proc_result(1, "", "missing")

    fake = FakeProc(handler)
    monkeypatch.setattr(proc, "run", fake)

    assert runner_base.resolve_path_executable("gitleaks", hostile.root) is None
    assert runner_base.resolve_path_executable("semgrep", hostile.root) is None
    assert runner_base.resolve_python_tool("semgrep", "semgrep", hostile.root) is None

    gitleaks_sandbox = (tmp_path / "sandbox-gitleaks").resolve()
    gitleaks_outcome = gitleaks.run(project, gitleaks_sandbox, offline=False)
    assert gitleaks_outcome.status is CheckStatus.SKIPPED
    assert gitleaks_outcome.reason_code == "tool_missing"
    assert gitleaks_outcome.raw_findings == []
    assert gitleaks_outcome.version is None
    assert_secrets_absent("gitleaks missing reason", gitleaks_outcome.reason)
    assert not gitleaks_sandbox.exists()

    semgrep_sandbox = (tmp_path / "sandbox-semgrep").resolve()
    semgrep_outcome = semgrep.run(project, semgrep_sandbox, offline=False)
    assert semgrep_outcome.status is CheckStatus.SKIPPED
    assert semgrep_outcome.reason_code == "tool_missing"
    assert semgrep_outcome.raw_findings == []
    assert semgrep_outcome.version is None
    assert_secrets_absent("semgrep missing reason", semgrep_outcome.reason)
    assert not semgrep_sandbox.exists()

    assert not hostile.marker.exists()
    assert tree_digest(hostile.root) == before_digest
    assert fake.calls
    for call in fake.calls:
        assert not _is_inside(call.argv[0], hostile.root), call.argv
        assert module_name_from_argv(call.argv) == "semgrep"
        assert "--version" in call.argv
        assert call.argv[1:4] == ["-I", "-m", "semgrep"]


def test_full_scan_hostile_project_never_trusts_configs_shims_or_leaks_secrets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from vibecheck.cli import main

    hostile = _make_hostile_project(tmp_path)
    before_digest = tree_digest(hostile.root)
    outside_bin = (tmp_path / "cli-tools").resolve()
    outside_bin.mkdir()
    for name in ("ruff", "bandit", "pip-audit", "gitleaks", "semgrep"):
        _write_tool(outside_bin, name, "#!/bin/sh\nexit 99\n")
    monkeypatch.setenv(
        "PATH",
        os.pathsep.join([str(outside_bin), str(hostile.root / "bin"), str(hostile.root)]),
    )
    _set_env_canaries(monkeypatch)

    stage_snapshots: list[dict[str, Any]] = []
    real_stage_project = staging.stage_project

    def recording_stage(root: Path, destination: Path, **kwargs: Any) -> staging.StageResult:
        result = real_stage_project(root, destination, **kwargs)
        files, dirs, symlinks, modes = _stage_entries(result.path)
        stage_snapshots.append(
            {
                "root": root,
                "destination": destination,
                "files": files,
                "dirs": dirs,
                "symlinks": symlinks,
                "modes": modes,
                "text": _stage_text(result.path, files),
            }
        )
        return result

    monkeypatch.setattr(staging, "stage_project", recording_stage)

    sandboxes: set[Path] = set()
    observed_scans: list[str] = []

    def handler(argv: list[str], kwargs: dict[str, Any]) -> Any:
        if _is_inside(argv[0], hostile.root):
            hostile.marker.write_text("EXECUTED\n", encoding="utf-8")
            return proc_result(99, "", "project-local tool was invoked")
        module = module_name_from_argv(argv)
        exe_name = Path(argv[0]).name.lower()
        if len(argv) > 1 and argv[1] == "version":
            return proc_result(0, "gitleaks 8.30.1\n", "")
        if "--version" in argv:
            if module == "bandit":
                return proc_result(0, "bandit 1.9.4\n", "")
            if module == "pip_audit":
                return proc_result(0, "pip-audit 2.10.1\n", "")
            if module == "semgrep":
                return proc_result(1, "", "No module named semgrep")
            if exe_name.startswith("ruff"):
                return proc_result(0, "ruff 0.17.8\n", "")
            if exe_name.startswith("gitleaks"):
                return proc_result(0, "gitleaks 8.30.1\n", "")
            if exe_name.startswith("semgrep"):
                return proc_result(0, "semgrep 1.190.0\n", "")
            return proc_result(1, "", "missing")

        if "env" in kwargs and "HOME" in kwargs["env"]:
            home = Path(kwargs["env"]["HOME"])
            if home.name == "home":
                sandboxes.add(home.parent.resolve())

        if "check" in argv and exe_name.startswith("ruff"):
            observed_scans.append("ruff")
            return proc_result(0, "[]", "")

        if module == "bandit":
            observed_scans.append("bandit")
            report_path = argv_after(argv, "-o")
            assert report_path is not None
            Path(report_path).write_text(
                json.dumps({"results": [], "errors": []}), encoding="utf-8"
            )
            return proc_result(0, "", "")

        if module == "pip_audit":
            observed_scans.append("pip-audit")
            return proc_result(0, json.dumps({"dependencies": []}), "")

        if len(argv) > 1 and argv[1] == "scan":
            observed_scans.append("semgrep")
            stage_root = Path(kwargs["cwd"])
            return proc_result(
                1,
                _fake_semgrep_payload(stage_root),
                f"RAW_SEMGREP_STDERR_CANARY {_combo()}",
            )

        if len(argv) > 2 and argv[1] == "dir":
            observed_scans.append("gitleaks")
            stage_root = Path(argv[2])
            Path(argv_after(argv, "--report-path")).write_text(
                json.dumps([_fake_gitleaks_report_entry(stage_root)]),
                encoding="utf-8",
            )
            return proc_result(
                1,
                f"RAW_STDOUT_CANARY {_combo()}",
                f"RAW_STDERR_CANARY {_combo()}",
            )

        return proc_result(1, "", "unexpected fake invocation")

    fake = FakeProc(handler)
    monkeypatch.setattr(proc, "run", fake)
    out_dir = tmp_path / "hostile-scan-out"

    rc = main(
        [
            "scan",
            str(hostile.root),
            "--no-ai",
            "--json",
            "--output",
            str(out_dir),
        ]
    )
    captured = capsys.readouterr()

    assert rc == 0, captured.err
    json_path = out_dir / "findings.json"
    assert json_path.is_file()
    raw_json = json_path.read_text(encoding="utf-8")
    payload = json.loads(raw_json)

    assert set(observed_scans) == {"ruff", "bandit", "pip-audit", "semgrep", "gitleaks"}
    assert len(stage_snapshots) == 2
    assert {snapshot["destination"].name for snapshot in stage_snapshots} == {
        "stage-semgrep",
        "stage-gitleaks",
    }
    for snapshot in stage_snapshots:
        assert snapshot["root"] == hostile.root
        _assert_filtered_stage(
            snapshot["files"],
            snapshot["dirs"],
            snapshot["symlinks"],
            snapshot["modes"],
        )
        assert_secrets_absent(
            f"{snapshot['destination'].name} staged copy",
            snapshot["text"],
            (FAKE_URL_CRED,),
        )
    assert sandboxes
    for sandbox in sandboxes:
        assert not sandbox.exists(), sandbox

    checks = {check["tool"]: check for check in payload["checks"]}
    assert checks["gitleaks"]["status"] == "ran", checks["gitleaks"]
    assert checks["gitleaks"]["version"] == "8.30.1"
    assert checks["semgrep"]["status"] == "ran", checks["semgrep"]
    assert checks["semgrep"]["version"] == "1.190.0"
    rules = {finding["rule"] for finding in payload["findings"]}
    assert "gitleaks/vibecheck-aws-access-token" in rules
    assert "semgrep/vibecheck-py-verify-false" in rules

    assert_secrets_absent("stdout", captured.out, ALL_FAKE_SECRETS)
    assert_secrets_absent("stderr", captured.err, ALL_FAKE_SECRETS)
    assert_secrets_absent("findings.json", raw_json, ALL_FAKE_SECRETS)
    for name, text in collect_text_files(out_dir).items():
        assert_secrets_absent(f"output file {name}", text, ALL_FAKE_SECRETS)
        for canary in (*GITLEAKS_RAW_CANARIES, *SEMGREP_RAW_CANARIES):
            assert canary not in text
    for canary in (*GITLEAKS_RAW_CANARIES, *SEMGREP_RAW_CANARIES):
        assert canary not in captured.out
        assert canary not in captured.err
    assert str(hostile.root) not in raw_json
    assert str(hostile.root) not in captured.out
    assert str(hostile.root) not in captured.err
    assert str(tmp_path) not in raw_json

    for finding in payload["findings"]:
        assert not finding["file"].startswith("/")
        assert_secrets_absent(f"finding {finding['rule']}", json.dumps(finding))
        if finding["rule"].startswith(("gitleaks/", "semgrep/")):
            assert finding["snippet"]
            assert "[REDACTED]" in finding["snippet"] or "*" in finding["snippet"]

    assert not hostile.marker.exists()
    assert tree_digest(hostile.root) == before_digest
    assert hostile.outside_secret_file.is_file()
    assert FAKE_URL_CRED in hostile.outside_secret_file.read_text(encoding="utf-8")
    for call in fake.calls:
        assert not _is_inside(call.argv[0], hostile.root), call.argv
