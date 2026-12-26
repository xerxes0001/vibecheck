"""CORE-safe tests for the pip-audit runner and strict manifest preflight."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

from vibecheck import proc
from vibecheck.detect import ProjectInfo, detect_project
from vibecheck.models import CheckStatus
from vibecheck.runners import base as runner_base
from vibecheck.runners import pip_audit

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "runners" / "pip_audit"
PREFIX = [sys.executable, "-I", "-m", "pip_audit"]
OFFLINE_REASON = (
    "Skipped because --offline is on; pip-audit needs internet access to look up "
    "known vulnerabilities."
)

VALID_PYLOCK = (
    b"# pylock exact bytes canary\n"
    b'lock-version = "1.0"\n'
    b"\n"
    b"[[packages]]\n"
    b'name = "requests"\n'
    b'version = "2.19.0"\n'
    b'wheels = [{ url = "https://files.pythonhosted.org/packages/abc.whl" }]\n'
    b'sdist = { url = "https://pypi.org/packages/abc.tar.gz" }\n'
)

VALID_REQUIREMENTS = (
    b"# pinned dependencies\n\nrequests==2.19.0  # PLANTED: PY-06\nurllib3==1.24.0\nidna==3.10\n"
)


def _write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _write(path: Path, text: str) -> None:
    _write_bytes(path, text.encode("utf-8"))


def _project(tmp_path: Path) -> ProjectInfo:
    project = tmp_path / "project"
    project.mkdir(parents=True, exist_ok=True)
    return detect_project(project)


def _fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def _result(
    returncode: int = 0,
    stdout: str = "",
    stderr: str = "",
    *,
    timed_out: bool = False,
    truncated: bool = False,
) -> proc.ProcResult:
    return proc.ProcResult(
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
        timed_out=timed_out,
        truncated=truncated,
    )


def _fake_resolve(
    monkeypatch: pytest.MonkeyPatch,
    captured: list[tuple[str, str, Path]] | None = None,
    *,
    value: tuple[list[str], str | None] | None = (list(PREFIX), "2.10.1"),
) -> None:
    def fake(
        module: str, executable_name: str, project_root: Path
    ) -> tuple[list[str], str | None] | None:
        if captured is not None:
            captured.append((module, executable_name, project_root))
        return value

    monkeypatch.setattr(runner_base, "resolve_python_tool", fake)


def _forbid_resolve_and_spawn(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("must not resolve or spawn")

    monkeypatch.setattr(runner_base, "resolve_python_tool", fail)
    monkeypatch.setattr(proc, "run", fail)


def _make_project(
    tmp_path: Path, *, requirements: bytes | None = VALID_REQUIREMENTS
) -> ProjectInfo:
    project = _project(tmp_path)
    _write(project.root / "app.py", "print('hello')\n")
    if requirements is not None:
        _write_bytes(project.root / "requirements.txt", requirements)
    return project


def _install_run(
    monkeypatch: pytest.MonkeyPatch,
    result: proc.ProcResult,
    captured: list[dict[str, Any]] | None = None,
    *,
    before: Any = None,
) -> None:
    def fake_run(argv: list[str], **kwargs: Any) -> proc.ProcResult:
        if captured is not None:
            captured.append({"argv": list(argv), **kwargs})
        if before is not None:
            before(argv, kwargs)
        return result

    monkeypatch.setattr(proc, "run", fake_run)


# ---------------------------------------------------------------------------
# Offline, manifest precedence and simple skips


def test_pip_audit_offline_skips_before_preflight_resolver_or_spawn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_project(tmp_path, requirements=b"--index-url https://evil.example\n")
    _forbid_resolve_and_spawn(monkeypatch)

    outcome = pip_audit.run(project, tmp_path / "sandbox", offline=True)

    assert outcome.tool == "pip-audit"
    assert outcome.status is CheckStatus.SKIPPED
    assert outcome.reason_code == "offline"
    assert outcome.reason == OFFLINE_REASON
    assert outcome.version is None
    assert outcome.raw_findings == []
    assert not (tmp_path / "sandbox").exists()


def test_pip_audit_constants_and_exports() -> None:
    assert pip_audit.TOOL_ID == "pip-audit"
    assert pip_audit.RULE_ID == "pip-audit/vulnerable-dependency"
    assert len(pip_audit._OFFLINE_REASON) > 0


def test_pip_audit_no_manifest_and_pyproject_only_skip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _forbid_resolve_and_spawn(monkeypatch)

    empty = _project(tmp_path / "empty")
    outcome = pip_audit.run(empty, tmp_path / "sandbox1", offline=False)
    assert outcome.status is CheckStatus.SKIPPED
    assert outcome.reason_code == "no_manifest"

    pyproject_only = _project(tmp_path / "pyproject")
    _write(pyproject_only.root / "pyproject.toml", "[project]\nname = 'demo'\n")
    outcome = pip_audit.run(pyproject_only, tmp_path / "sandbox2", offline=False)
    assert outcome.status is CheckStatus.SKIPPED
    assert outcome.reason_code == "unsupported_manifest"

    dev_only = _project(tmp_path / "devonly")
    _write(dev_only.root / "requirements-dev.txt", "requests==2.19.0\n")
    outcome = pip_audit.run(dev_only, tmp_path / "sandbox3", offline=False)
    assert outcome.status is CheckStatus.SKIPPED
    assert outcome.reason_code == "no_manifest"
    assert not (tmp_path / "sandbox1").exists()
    assert not (tmp_path / "sandbox2").exists()
    assert not (tmp_path / "sandbox3").exists()


def test_pip_audit_pylock_takes_precedence_and_invalid_pylock_does_not_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    _write_bytes(project / "requirements.txt", VALID_REQUIREMENTS)
    _write_bytes(project / "pylock.toml", VALID_PYLOCK)
    info = detect_project(project)

    captured: list[tuple[str, str, Path]] = []
    _fake_resolve(monkeypatch, captured)
    argv_calls: list[list[str]] = []

    def fake_run(argv: list[str], **kwargs: Any) -> proc.ProcResult:
        argv_calls.append(list(argv))
        return _result(0, _fixture("clean.json"))

    monkeypatch.setattr(proc, "run", fake_run)
    outcome = pip_audit.run(info, tmp_path / "sandbox", offline=False)
    assert outcome.status is CheckStatus.RAN
    assert captured == [("pip_audit", "pip-audit", info.root)]
    assert argv_calls[0][:5] == [*PREFIX, "--locked"]
    assert not (tmp_path / "sandbox" / "pins.txt").exists()

    # With an unsafe pylock, skip instead of falling back to requirements.txt.
    _write_bytes(project / "pylock.toml", b'lock-version = "1.0"\npackages = []\n')
    _forbid_resolve_and_spawn(monkeypatch)
    outcome = pip_audit.run(info, tmp_path / "sandbox2", offline=False)
    assert outcome.status is CheckStatus.SKIPPED
    assert outcome.reason_code == "unsupported_manifest"


def test_pip_audit_missing_tool_skips_without_writing_sandbox_or_spawn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_project(tmp_path)
    _fake_resolve(monkeypatch, value=None)
    monkeypatch.setattr(
        proc,
        "run",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("must not spawn")),
    )

    outcome = pip_audit.run(project, tmp_path / "sandbox", offline=False)

    assert outcome.status is CheckStatus.SKIPPED
    assert outcome.reason_code == "tool_missing"
    assert outcome.version is None
    assert outcome.raw_findings == []
    assert not (tmp_path / "sandbox").exists()


def test_pip_audit_missing_tool_for_pylock_does_not_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _project(tmp_path)
    _write_bytes(project.root / "pylock.toml", VALID_PYLOCK)
    _fake_resolve(monkeypatch, value=None)
    monkeypatch.setattr(
        proc,
        "run",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("must not spawn")),
    )

    outcome = pip_audit.run(project, tmp_path / "sandbox", offline=False)

    assert outcome.status is CheckStatus.SKIPPED
    assert outcome.reason_code == "tool_missing"
    assert not (tmp_path / "sandbox" / "pylockdir").exists()


def test_pip_audit_resolver_exception_is_tool_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_project(tmp_path)

    def exploding(module: str, executable_name: str, root: Path) -> Any:
        raise RuntimeError("RAW_CANARY resolver failed")

    monkeypatch.setattr(runner_base, "resolve_python_tool", exploding)
    monkeypatch.setattr(
        proc,
        "run",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("must not spawn")),
    )

    outcome = pip_audit.run(project, tmp_path / "sandbox", offline=False)

    assert outcome.status is CheckStatus.SKIPPED
    assert outcome.reason_code == "tool_missing"
    assert "RAW_CANARY" not in outcome.reason


# ---------------------------------------------------------------------------
# Pylock preflight and execution


def test_pip_audit_pylock_copies_exact_bytes_and_runs_locked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _project(tmp_path)
    _write_bytes(project.root / "pylock.toml", VALID_PYLOCK)
    sandbox = tmp_path / "sandbox"
    captured: list[dict[str, Any]] = []
    copied: list[bytes] = []

    def before(argv: list[str], kwargs: dict[str, Any]) -> None:
        copied.append((sandbox / "pylockdir" / "pylock.toml").read_bytes())
        assert not (sandbox / "pins.txt").exists()

    _fake_resolve(monkeypatch)
    _install_run(
        monkeypatch,
        _result(1, _fixture("vulnerable.json"), "RAW_STDERR_CANARY"),
        captured,
        before=before,
    )
    monkeypatch.setenv("PIP_INDEX_URL", "https://evil.example/simple")

    outcome = pip_audit.run(project, sandbox, offline=False)

    assert outcome.tool == "pip-audit"
    assert outcome.status is CheckStatus.RAN
    assert outcome.version == "2.10.1"
    assert outcome.reason_code == ""
    assert captured[0]["argv"] == [
        *PREFIX,
        "--locked",
        str(sandbox / "pylockdir"),
        "--format",
        "json",
        "--progress-spinner",
        "off",
        "--timeout",
        "15",
        "--cache-dir",
        str(sandbox / "pip-audit-cache"),
    ]
    assert str(project.root) not in captured[0]["argv"]
    assert Path(captured[0]["cwd"]) == sandbox
    assert captured[0]["timeout"] == 90
    env = captured[0]["env"]
    assert env["HOME"] == str(sandbox / "home")
    assert env["TMPDIR"] == str(sandbox / "tmp")
    assert env["NO_COLOR"] == "1"
    assert env["PYTHONIOENCODING"] == "utf-8"
    assert env["PIP_CONFIG_FILE"] == os.devnull
    assert env["PIP_NO_INPUT"] == "1"
    assert env["PIP_DISABLE_PIP_VERSION_CHECK"] == "1"
    assert "PIP_INDEX_URL" not in env
    assert copied == [VALID_PYLOCK]
    assert (sandbox / "pylockdir" / "pylock.toml").read_bytes() == VALID_PYLOCK

    assert [(f.rule, f.file, f.line, f.end_line) for f in outcome.raw_findings] == [
        ("pip-audit/vulnerable-dependency", "pylock.toml", 1, None),
        ("pip-audit/vulnerable-dependency", "pylock.toml", 1, None),
    ]
    assert outcome.raw_findings[0].snippet == "# pylock exact bytes canary"
    assert outcome.raw_findings[0].metadata == {
        "package": "requests",
        "version": "2.19.0",
        "vuln_ids": "GHSA-AAAA-1111, GHSA-BBBB-2222",
        "fix_versions": "2.19.1, 2.20.0",
    }
    assert outcome.raw_findings[1].metadata == {
        "package": "urllib3",
        "version": "1.24.0",
        "vuln_ids": "GHSA-CCCC-3333",
        "fix_versions": "unknown",
    }
    dumped = repr(outcome)
    for canary in ("RAW_DESCRIPTION_CANARY", "RAW_STDERR_CANARY"):
        assert canary not in dumped


@pytest.mark.parametrize(
    ("name", "data", "reason_code"),
    [
        ("invalid_toml", b"not = [toml", "unsafe_or_unsupported_entry"),
        ("empty", b"", "unsafe_or_unsupported_entry"),
        ("invalid_utf8", b"\xff\xfe", "unsafe_or_unsupported_entry"),
        ("nul", b'lock-version = "1.0"\n\x00', "unsafe_or_unsupported_entry"),
        (
            "missing_packages",
            b'lock-version = "1.0"\n',
            "unsupported_manifest",
        ),
        (
            "empty_packages",
            b'lock-version = "1.0"\npackages = []\n',
            "unsupported_manifest",
        ),
        (
            "blank_lock_version",
            b'lock-version = " "\npackages = [{ name = "x", version = "1.0" }]\n',
            "unsafe_or_unsupported_entry",
        ),
        (
            "packages_not_list",
            b'lock-version = "1.0"\npackages = "x"\n',
            "unsafe_or_unsupported_entry",
        ),
        (
            "package_not_table",
            b'lock-version = "1.0"\npackages = ["x"]\n',
            "unsafe_or_unsupported_entry",
        ),
        (
            "bad_name",
            b'lock-version = "1.0"\npackages = [{ name = "bad name", version = "1.0" }]\n',
            "unsafe_or_unsupported_entry",
        ),
        (
            "bad_name_leading_dash",
            b'lock-version = "1.0"\npackages = [{ name = "-bad", version = "1.0" }]\n',
            "unsafe_or_unsupported_entry",
        ),
        (
            "bad_version",
            b'lock-version = "1.0"\npackages = [{ name = "x", version = "1.0/2" }]\n',
            "unsafe_or_unsupported_entry",
        ),
        (
            "missing_version",
            b'lock-version = "1.0"\npackages = [{ name = "x" }]\n',
            "unsafe_or_unsupported_entry",
        ),
        (
            "banned_toplevel_vcs",
            b'lock-version = "1.0"\npackages = [{ name = "x", version = "1.0" }]\nvcs = "git"\n',
            "unsafe_or_unsupported_entry",
        ),
        (
            "custom_toplevel_url",
            b'lock-version = "1.0"\npackages = [{ name = "x", version = "1.0" }]\n'
            b'url = "https://evil.example/x"\n',
            "unsafe_or_unsupported_entry",
        ),
        (
            "banned_vcs",
            b'lock-version = "1.0"\npackages = [{ name = "x", version = "1.0", '
            b'vcs = { type = "git", url = "https://github.com/a/b" } }]\n',
            "unsafe_or_unsupported_entry",
        ),
        (
            "banned_directory",
            b'lock-version = "1.0"\npackages = [{ name = "x", version = "1.0", '
            b'directory = { path = "../x" } }]\n',
            "unsafe_or_unsupported_entry",
        ),
        (
            "banned_archive",
            b'lock-version = "1.0"\npackages = [{ name = "x", version = "1.0", '
            b'archive = { url = "https://files.pythonhosted.org/x.whl" } }]\n',
            "unsafe_or_unsupported_entry",
        ),
        (
            "banned_path",
            b'lock-version = "1.0"\npackages = [{ name = "x", version = "1.0", path = "." }]\n',
            "unsafe_or_unsupported_entry",
        ),
        (
            "banned_editable",
            b'lock-version = "1.0"\npackages = [{ name = "x", version = "1.0", '
            b"editable = true }]\n",
            "unsafe_or_unsupported_entry",
        ),
        (
            "banned_nested_key",
            b'lock-version = "1.0"\npackages = [{ name = "x", version = "1.0", '
            b'wheels = [{ url = "https://files.pythonhosted.org/x.whl", vcs = "git" }] }]\n',
            "unsafe_or_unsupported_entry",
        ),
        (
            "custom_wheel_host",
            b'lock-version = "1.0"\npackages = [{ name = "x", version = "1.0", '
            b'wheels = [{ url = "https://evil.example/x.whl" }] }]\n',
            "unsafe_or_unsupported_entry",
        ),
        (
            "custom_sdist_host",
            b'lock-version = "1.0"\npackages = [{ name = "x", version = "1.0", '
            b'sdist = { url = "https://example.com/x.tar.gz" } }]\n',
            "unsafe_or_unsupported_entry",
        ),
        (
            "file_url",
            b'lock-version = "1.0"\npackages = [{ name = "x", version = "1.0", '
            b'wheels = [{ url = "file:///etc/passwd" }] }]\n',
            "unsafe_or_unsupported_entry",
        ),
        (
            "git_plus_url",
            b'lock-version = "1.0"\npackages = [{ name = "x", version = "1.0", '
            b'sdist = { url = "git+https://github.com/a/b" } }]\n',
            "unsafe_or_unsupported_entry",
        ),
        (
            "url_with_whitespace",
            b'lock-version = "1.0"\npackages = [{ name = "x", version = "1.0", '
            b'sdist = { url = "https://files.pythonhosted.org/a b.tar.gz" } }]\n',
            "unsafe_or_unsupported_entry",
        ),
        (
            "url_not_string",
            b'lock-version = "1.0"\npackages = [{ name = "x", version = "1.0", '
            b"sdist = { url = 1 } }]\n",
            "unsafe_or_unsupported_entry",
        ),
        (
            "wheels_not_list",
            b'lock-version = "1.0"\npackages = [{ name = "x", version = "1.0", wheels = "x" }]\n',
            "unsafe_or_unsupported_entry",
        ),
        (
            "wheel_not_table",
            b'lock-version = "1.0"\npackages = [{ name = "x", version = "1.0", wheels = ["x"] }]\n',
            "unsafe_or_unsupported_entry",
        ),
        (
            "sdist_not_table",
            b'lock-version = "1.0"\npackages = [{ name = "x", version = "1.0", sdist = "x" }]\n',
            "unsafe_or_unsupported_entry",
        ),
    ],
)
def test_pip_audit_unsafe_pylock_skips_without_resolving_or_spawning(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    data: bytes,
    reason_code: str,
) -> None:
    del name
    project = _project(tmp_path)
    _write_bytes(project.root / "pylock.toml", data)
    _forbid_resolve_and_spawn(monkeypatch)

    outcome = pip_audit.run(project, tmp_path / "sandbox", offline=False)

    assert outcome.status is CheckStatus.SKIPPED
    assert outcome.reason_code == reason_code
    assert outcome.version is None
    assert outcome.raw_findings == []
    assert not (tmp_path / "sandbox").exists()


def test_pip_audit_oversized_pylock_skips(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = _project(tmp_path)
    _write_bytes(project.root / "pylock.toml", VALID_PYLOCK)
    _forbid_resolve_and_spawn(monkeypatch)
    monkeypatch.setattr(pip_audit, "_MAX_MANIFEST_BYTES", 10)

    outcome = pip_audit.run(project, tmp_path / "sandbox", offline=False)

    assert outcome.status is CheckStatus.SKIPPED
    assert outcome.reason_code == "unsafe_or_unsupported_entry"


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlink semantics")
def test_pip_audit_symlink_manifests_are_ignored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = tmp_path / "outside.toml"
    _write_bytes(outside, VALID_PYLOCK)
    project = _project(tmp_path)
    (project.root / "pylock.toml").symlink_to(outside)

    _forbid_resolve_and_spawn(monkeypatch)
    outcome = pip_audit.run(project, tmp_path / "sandbox", offline=False)
    assert outcome.status is CheckStatus.SKIPPED
    assert outcome.reason_code == "no_manifest"

    # A symlinked pylock is not used even when requirements.txt is valid.
    _write_bytes(project.root / "requirements.txt", VALID_REQUIREMENTS)
    _fake_resolve(monkeypatch)
    _install_run(monkeypatch, _result(0, _fixture("clean.json")))
    outcome = pip_audit.run(project, tmp_path / "sandbox2", offline=False)
    assert outcome.status is CheckStatus.RAN


# ---------------------------------------------------------------------------
# Requirements preflight and execution


def test_pip_audit_requirements_generates_clean_pins_and_maps_lines(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _project(tmp_path)
    requirements = (
        "\ufeff# pinned dependencies\r\n"
        "\r\n"
        "requests==2.19.0  # PLANTED: PY-06\r\n"
        "urllib3==1.24.0\r\n"
        "My_Package==1.0\r\n"
    ).encode("utf-8")
    _write_bytes(project.root / "requirements.txt", requirements)
    sandbox = tmp_path / "sandbox"
    captured: list[dict[str, Any]] = []
    pins_seen: list[bytes] = []

    def before(argv: list[str], kwargs: dict[str, Any]) -> None:
        pins_seen.append((sandbox / "pins.txt").read_bytes())
        assert not (sandbox / "pylockdir").exists()

    _fake_resolve(monkeypatch)
    _install_run(
        monkeypatch,
        _result(1, _fixture("vulnerable.json"), "RAW_STDERR_CANARY"),
        captured,
        before=before,
    )

    outcome = pip_audit.run(project, sandbox, offline=False)

    assert outcome.status is CheckStatus.RAN
    assert outcome.version == "2.10.1"
    assert captured[0]["argv"] == [
        *PREFIX,
        "-r",
        str(sandbox / "pins.txt"),
        "--no-deps",
        "--disable-pip",
        "--format",
        "json",
        "--progress-spinner",
        "off",
        "--timeout",
        "15",
        "--cache-dir",
        str(sandbox / "pip-audit-cache"),
    ]
    assert str(project.root) not in captured[0]["argv"]
    assert Path(captured[0]["cwd"]) == sandbox
    assert captured[0]["timeout"] == 90
    assert captured[0]["env"]["PIP_CONFIG_FILE"] == os.devnull
    assert captured[0]["env"]["PIP_NO_INPUT"] == "1"
    assert captured[0]["env"]["PIP_DISABLE_PIP_VERSION_CHECK"] == "1"
    assert pins_seen == [b"requests==2.19.0\nurllib3==1.24.0\nMy_Package==1.0\n"]

    assert [(f.file, f.line) for f in outcome.raw_findings] == [
        ("requirements.txt", 3),
        ("requirements.txt", 4),
    ]
    assert outcome.raw_findings[0].snippet == "requests==2.19.0 # PLANTED: PY-06"
    assert outcome.raw_findings[1].snippet == "urllib3==1.24.0"
    assert outcome.raw_findings[0].metadata["package"] == "requests"
    assert outcome.raw_findings[0].metadata["version"] == "2.19.0"
    assert outcome.raw_findings[0].metadata["vuln_ids"] == ("GHSA-AAAA-1111, GHSA-BBBB-2222")
    assert outcome.raw_findings[0].metadata["fix_versions"] == "2.19.1, 2.20.0"
    assert outcome.raw_findings[1].metadata["fix_versions"] == "unknown"
    dumped = repr(outcome)
    for canary in ("RAW_DESCRIPTION_CANARY", "RAW_STDERR_CANARY"):
        assert canary not in dumped


def test_pip_audit_requirements_maps_canonical_name_to_pin_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _project(tmp_path)
    _write_bytes(
        project.root / "requirements.txt",
        b"# header\nMy_Package==1.0\n",
    )
    payload = json.dumps(
        {
            "dependencies": [
                {
                    "name": "my-package",
                    "version": "1.0",
                    "vulns": [{"id": "GHSA-X", "fix_versions": ["1.1"]}],
                }
            ]
        }
    )
    _fake_resolve(monkeypatch)
    _install_run(monkeypatch, _result(1, payload))

    outcome = pip_audit.run(project, tmp_path / "sandbox", offline=False)

    assert outcome.status is CheckStatus.RAN
    assert len(outcome.raw_findings) == 1
    finding = outcome.raw_findings[0]
    assert finding.file == "requirements.txt"
    assert finding.line == 2
    assert finding.snippet == "My_Package==1.0"


def test_pip_audit_requirements_dedupes_identical_and_rejects_conflicting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _project(tmp_path)
    _write_bytes(
        project.root / "requirements.txt",
        b"My_Package==1.0\nmy-package==1.0\nrequests==2.19.0\n",
    )
    sandbox = tmp_path / "sandbox"
    _fake_resolve(monkeypatch)
    captured: list[dict[str, Any]] = []

    def before(argv: list[str], kwargs: dict[str, Any]) -> None:
        assert (sandbox / "pins.txt").read_text(encoding="utf-8") == (
            "My_Package==1.0\nrequests==2.19.0\n"
        )

    _install_run(
        monkeypatch,
        _result(0, _fixture("clean.json")),
        captured,
        before=before,
    )
    outcome = pip_audit.run(project, sandbox, offline=False)
    assert outcome.status is CheckStatus.RAN

    _write_bytes(
        project.root / "requirements.txt",
        b"My_Package==1.0\nmy-package==2.0\n",
    )
    _forbid_resolve_and_spawn(monkeypatch)
    outcome = pip_audit.run(project, tmp_path / "sandbox2", offline=False)
    assert outcome.status is CheckStatus.SKIPPED
    assert outcome.reason_code == "unsafe_or_unsupported_entry"


@pytest.mark.parametrize(
    "requirements",
    [
        b"-r other.txt\n",
        b"-e .\n",
        b"requests>=2.0\n",
        b"requests==2.*\n",
        b"requests\n",
        b"requests==2.19.0; python_version > '3.8'\n",
        b"requests[security]==2.19.0\n",
        b"git+https://github.com/x/y.git\n",
        b"https://example.com/pkg-1.0.whl\n",
        b"./local\n",
        b"--index-url https://evil.example/simple\n",
        b"requests==2.19.0 --hash=sha256:abc\n",
        b"requests===2.19.0\n",
        b"# only a comment\n\n",
        b"\x00",
        b"\xff\xfe",
        b"requests==2.19.0\n-r other.txt\n",
        b"requests==2.19.0 \\\n  --hash=sha256:abc\n",
        b"requests==2.19.0\nrequests==2.20.0\n",
    ],
)
def test_pip_audit_unsafe_requirements_skips_without_resolve_or_spawn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, requirements: bytes
) -> None:
    project = _project(tmp_path)
    _write_bytes(project.root / "requirements.txt", requirements)
    _write(project.root / "pyproject.toml", "[project]\nname = 'demo'\n")
    _forbid_resolve_and_spawn(monkeypatch)

    outcome = pip_audit.run(project, tmp_path / "sandbox", offline=False)

    assert outcome.status is CheckStatus.SKIPPED
    assert outcome.reason_code == "unsafe_or_unsupported_entry"
    assert outcome.version is None
    assert outcome.raw_findings == []
    assert not (tmp_path / "sandbox").exists()


def test_pip_audit_oversized_requirements_skips(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _project(tmp_path)
    _write_bytes(project.root / "requirements.txt", b"requests==2.19.0\n")
    _forbid_resolve_and_spawn(monkeypatch)
    monkeypatch.setattr(pip_audit, "_MAX_MANIFEST_BYTES", 5)

    outcome = pip_audit.run(project, tmp_path / "sandbox", offline=False)

    assert outcome.status is CheckStatus.SKIPPED
    assert outcome.reason_code == "unsafe_or_unsupported_entry"


def test_pip_audit_prepare_copy_failure_is_tool_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_project(tmp_path)
    _fake_resolve(monkeypatch)
    monkeypatch.setattr(
        proc,
        "run",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("must not spawn")),
    )

    def fail_copy(plan: Any, sandbox: Path) -> None:
        raise OSError("RAW_CANARY write failed")

    monkeypatch.setattr(pip_audit, "_prepare_sandbox_copy", fail_copy)

    outcome = pip_audit.run(project, tmp_path / "sandbox", offline=False)

    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "tool_error"
    assert outcome.version == "2.10.1"
    assert outcome.raw_findings == []
    assert "RAW_CANARY" not in outcome.reason


# ---------------------------------------------------------------------------
# Output parsing


def test_pip_audit_clean_output_exit_zero_and_one_are_ran(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_project(tmp_path)
    _fake_resolve(monkeypatch)
    clean = _fixture("clean.json")

    for returncode in (0, 1):
        monkeypatch.setattr(proc, "run", lambda argv, code=returncode, **kw: _result(code, clean))
        outcome = pip_audit.run(project, tmp_path / "sandbox", offline=False)
        assert outcome.status is CheckStatus.RAN
        assert outcome.raw_findings == []


def test_pip_audit_vulnerable_output_metadata_sorted_unique(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_project(tmp_path)
    _fake_resolve(monkeypatch)
    payload = json.dumps(
        {
            "dependencies": [
                {
                    "name": "pkg",
                    "version": "1.0",
                    "vulns": [
                        {"id": "GHSA-Z", "fix_versions": ["2.0", "1.5", "1.5"]},
                        {"id": "GHSA-A"},
                        {"id": "GHSA-Z", "fix_versions": ["2.0"]},
                    ],
                }
            ]
        }
    )
    _install_run(monkeypatch, _result(1, payload))

    outcome = pip_audit.run(project, tmp_path / "sandbox", offline=False)

    assert outcome.status is CheckStatus.RAN
    assert len(outcome.raw_findings) == 1
    metadata = outcome.raw_findings[0].metadata
    assert metadata["vuln_ids"] == "GHSA-A, GHSA-Z"
    assert metadata["fix_versions"] == "1.5, 2.0"


def test_pip_audit_skip_reason_fails_and_preserves_valid_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_project(tmp_path)
    _fake_resolve(monkeypatch)
    _install_run(monkeypatch, _result(0, _fixture("skip_reason.json")))

    outcome = pip_audit.run(project, tmp_path / "sandbox", offline=False)

    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "partial_output"
    assert [f.metadata["package"] for f in outcome.raw_findings] == ["requests"]
    dumped = repr(outcome)
    assert "RAW_SKIP_REASON_CANARY" not in dumped
    assert "RAW_DESCRIPTION_CANARY" not in dumped


def test_pip_audit_malformed_fixture_fails_and_preserves_valid_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_project(tmp_path)
    _fake_resolve(monkeypatch)
    _install_run(monkeypatch, _result(1, _fixture("malformed.json")))

    outcome = pip_audit.run(project, tmp_path / "sandbox", offline=False)

    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "partial_output"
    assert len(outcome.raw_findings) == 1
    finding = outcome.raw_findings[0]
    assert finding.metadata["package"] == "requests"
    assert finding.metadata["vuln_ids"] == "GHSA-AAAA-1111"
    assert finding.metadata["fix_versions"] == "2.20.0"


@pytest.mark.parametrize(
    "payload",
    [
        "",
        "not json",
        "[]",
        '"string"',
        "{}",
        json.dumps({"dependencies": {}}),
        json.dumps({"dependencies": None}),
        json.dumps({"dependencies": "x"}),
    ],
)
def test_pip_audit_invalid_output_json_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, payload: str
) -> None:
    project = _make_project(tmp_path)
    _fake_resolve(monkeypatch)
    _install_run(monkeypatch, _result(1, payload))

    outcome = pip_audit.run(project, tmp_path / "sandbox", offline=False)

    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "invalid_output"
    assert outcome.raw_findings == []


def test_pip_audit_unexpected_exit_timeout_truncation_preserve_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_project(tmp_path)
    _fake_resolve(monkeypatch)
    vulnerable = _fixture("vulnerable.json")

    _install_run(monkeypatch, _result(2, vulnerable))
    outcome = pip_audit.run(project, tmp_path / "sandbox", offline=False)
    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "unexpected_exit"
    assert len(outcome.raw_findings) == 2

    _install_run(monkeypatch, _result(1, vulnerable, timed_out=True))
    outcome = pip_audit.run(project, tmp_path / "sandbox", offline=False)
    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "timeout"
    assert len(outcome.raw_findings) == 2

    _install_run(monkeypatch, _result(1, vulnerable, truncated=True))
    outcome = pip_audit.run(project, tmp_path / "sandbox", offline=False)
    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "invalid_output"
    assert len(outcome.raw_findings) == 2

    _install_run(monkeypatch, _result(1, "broken", timed_out=True))
    outcome = pip_audit.run(project, tmp_path / "sandbox", offline=False)
    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "timeout"
    assert outcome.raw_findings == []


@pytest.mark.parametrize(
    "bad_dependency",
    [
        "not-a-dict",
        {"version": "1.0", "vulns": []},
        {"name": "", "version": "1.0", "vulns": []},
        {"name": 1, "version": "1.0", "vulns": []},
        {"name": "pkg", "vulns": []},
        {"name": "pkg", "version": "", "vulns": []},
        {"name": "pkg", "version": 1, "vulns": []},
        {"name": "pkg", "version": "1.0"},
        {"name": "pkg", "version": "1.0", "vulns": None},
        {"name": "pkg", "version": "1.0", "vulns": {}},
        {
            "name": "pkg",
            "version": "1.0",
            "vulns": [{"id": "GHSA-X", "fix_versions": ["2.0"]}],
            "skip_reason": "RAW_SKIP_REASON_CANARY",
        },
        {"name": "pkg", "version": "1.0", "vulns": [], "skip_reason": 123},
    ],
)
def test_pip_audit_malformed_dependency_fails_partial_and_keeps_valid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_dependency: object
) -> None:
    project = _make_project(tmp_path)
    _fake_resolve(monkeypatch)
    payload = json.dumps(
        {
            "dependencies": [
                {
                    "name": "requests",
                    "version": "2.19.0",
                    "vulns": [{"id": "GHSA-A", "fix_versions": ["2.20.0"]}],
                },
                bad_dependency,
            ]
        }
    )
    _install_run(monkeypatch, _result(0, payload))

    outcome = pip_audit.run(project, tmp_path / "sandbox", offline=False)

    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "partial_output"
    assert [f.metadata["package"] for f in outcome.raw_findings] == ["requests"]
    assert "RAW_SKIP_REASON_CANARY" not in repr(outcome)


@pytest.mark.parametrize(
    "vulns",
    [
        ["not-a-dict"],
        [{"fix_versions": ["2.0"]}],
        [{"id": "", "fix_versions": ["2.0"]}],
        [{"id": 1, "fix_versions": ["2.0"]}],
        [{"id": "GHSA-A", "fix_versions": "2.0"}],
        [{"id": "GHSA-A", "fix_versions": ["2.0", 3]}],
        [{"id": "GHSA-A", "fix_versions": ["2.0", ""]}],
        [{"id": "GHSA-A", "fix_versions": ["2.0"]}, "bad"],
    ],
)
def test_pip_audit_malformed_vuln_fails_partial_and_keeps_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, vulns: list[object]
) -> None:
    project = _make_project(tmp_path)
    _fake_resolve(monkeypatch)
    payload = json.dumps(
        {
            "dependencies": [
                {
                    "name": "requests",
                    "version": "2.19.0",
                    "vulns": vulns,
                }
            ]
        }
    )
    _install_run(monkeypatch, _result(1, payload))

    outcome = pip_audit.run(project, tmp_path / "sandbox", offline=False)

    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "partial_output"
    has_valid_id = bool(vulns and isinstance(vulns[0], dict) and vulns[0].get("id") == "GHSA-A")
    if has_valid_id:
        assert len(outcome.raw_findings) == 1
        assert outcome.raw_findings[0].metadata["package"] == "requests"
        assert outcome.raw_findings[0].metadata["vuln_ids"] == "GHSA-A"
    else:
        assert outcome.raw_findings == []


def test_pip_audit_empty_skip_reason_and_empty_vulns_not_partial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_project(tmp_path)
    _fake_resolve(monkeypatch)
    payload = json.dumps(
        {
            "dependencies": [
                {
                    "name": "idna",
                    "version": "3.10",
                    "vulns": [],
                    "skip_reason": "",
                }
            ]
        }
    )
    _install_run(monkeypatch, _result(0, payload))

    outcome = pip_audit.run(project, tmp_path / "sandbox", offline=False)

    assert outcome.status is CheckStatus.RAN
    assert outcome.raw_findings == []


def test_pip_audit_fix_versions_missing_or_empty_is_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _make_project(tmp_path)
    _fake_resolve(monkeypatch)
    payload = json.dumps(
        {
            "dependencies": [
                {
                    "name": "pkg",
                    "version": "1.0",
                    "vulns": [
                        {"id": "GHSA-A"},
                        {"id": "GHSA-B", "fix_versions": []},
                        {"id": "GHSA-C", "fix_versions": None},
                    ],
                }
            ]
        }
    )
    _install_run(monkeypatch, _result(1, payload))

    outcome = pip_audit.run(project, tmp_path / "sandbox", offline=False)

    assert outcome.status is CheckStatus.RAN
    assert outcome.raw_findings[0].metadata["fix_versions"] == "unknown"
    assert outcome.raw_findings[0].metadata["vuln_ids"] == "GHSA-A, GHSA-B, GHSA-C"


@pytest.mark.parametrize("exc", [OSError("fail"), ValueError("bad"), RuntimeError("boom")])
def test_pip_audit_proc_exception_is_tool_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exc: Exception
) -> None:
    project = _make_project(tmp_path)
    _fake_resolve(monkeypatch)

    def fake_run(argv: list[str], **kwargs: Any) -> proc.ProcResult:
        raise exc

    monkeypatch.setattr(proc, "run", fake_run)

    outcome = pip_audit.run(project, tmp_path / "sandbox", offline=False)

    assert outcome.status is CheckStatus.FAILED
    assert outcome.reason_code == "tool_error"
    assert outcome.version == "2.10.1"
    assert outcome.raw_findings == []
    assert str(exc) not in outcome.reason
