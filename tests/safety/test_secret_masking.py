"""Safety tests: fake secrets must never leak into reports, errors or logs."""

from __future__ import annotations

import json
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
    FAKE_URL_PASSWORD,
    FakeProc,
    argv_after,
    collect_text_files,
    module_name_from_argv,
    proc_result,
    tree_digest,
)

PEM_HEADER = "-----BEGIN " + "PRIVATE KEY-----"
LEAK_VALUES = (*ALL_FAKE_SECRETS, PEM_HEADER)

RAW_GITLEAKS_CANARIES = (
    "RAW_GITLEAKS_MATCH_CANARY",
    "RAW_GITLEAKS_SECRET_CANARY",
    "RAW_GITLEAKS_DESCRIPTION_CANARY",
    "RAW_GITLEAKS_FINGERPRINT_CANARY",
    "RAW_GITLEAKS_TAGS_CANARY",
    "RAW_GITLEAKS_FILE_CANARY",
    "RAW_GITLEAKS_SYMLINK_CANARY",
    "RAW_GITLEAKS_COMMIT_CANARY",
    "RAW_GITLEAKS_AUTHOR_CANARY",
    "RAW_GITLEAKS_EMAIL_CANARY",
    "RAW_GITLEAKS_MESSAGE_CANARY",
    "RAW_GITLEAKS_STDOUT_CANARY",
    "RAW_GITLEAKS_STDERR_CANARY",
    "RAW_GITLEAKS_JSON_CANARY",
)
RAW_SEMGREP_CANARIES = (
    "RAW_SEMGREP_MESSAGE_CANARY",
    "RAW_SEMGREP_LINES_CANARY",
    "RAW_SEMGREP_METADATA_CANARY",
    "RAW_SEMGREP_FINGERPRINT_CANARY",
    "RAW_SEMGREP_FIX_CANARY",
    "RAW_SEMGREP_METAVAR_CANARY",
    "RAW_SEMGREP_TOP_FINGERPRINT_CANARY",
    "RAW_SEMGREP_TOP_CANARY",
    "RAW_SEMGREP_ERROR_CANARY",
    "RAW_SEMGREP_ERROR_PATH_CANARY",
    "RAW_SEMGREP_SPAN_CANARY",
    "RAW_SEMGREP_PATH_CANARY",
    "RAW_SEMGREP_STDERR_CANARY",
    "RAW_SEMGREP_JSON_CANARY",
)
ALL_RAW_CANARIES = (*RAW_GITLEAKS_CANARIES, *RAW_SEMGREP_CANARIES)


def _raw_combo() -> str:
    return " ".join(LEAK_VALUES)


def make_secret_project(tmp_path: Path) -> Path:
    project = tmp_path / "secretproj"
    project.mkdir()
    (project / "app.py").write_text(
        "\n".join(
            [
                f'AWS_ACCESS_KEY_ID = "{FAKE_AWS_KEY}"',
                f'DB_PASSWORD = "{FAKE_DB_PASSWORD}"',
                f'GITHUB_TOKEN = "{FAKE_GITHUB_TOKEN}"',
                f'API_URL = "{FAKE_URL_CRED}"',
                'SMTP_PASSWORD = "SuperSecretPassword12345"',
                "def used():\n    return 1",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (project / "requirements.txt").write_text(
        "requests==2.19.0  # pinned fake dependency\n", encoding="utf-8"
    )
    (project / "cert.pem").write_text(f"{FAKE_PEM_BLOCK}\n", encoding="utf-8")
    return project


def make_fake_bin(tmp_path: Path) -> Path:
    fake_bin = tmp_path / "fake-bin"
    fake_bin.mkdir(exist_ok=True)
    # Placeholder binaries are never executed: proc.run is monkeypatched.
    for name in ("ruff", "gitleaks", "semgrep"):
        for filename in (name, f"{name}.exe"):
            path = fake_bin / filename
            path.write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
            path.chmod(0o755)
    return fake_bin


def make_secret_leaking_proc(project: Path) -> FakeProc:
    app = str(project / "app.py")
    combo = " ".join(
        (FAKE_AWS_KEY, FAKE_DB_PASSWORD, FAKE_GITHUB_TOKEN, FAKE_URL_CRED, FAKE_PEM_BLOCK)
    )

    def handler(argv: list[str], kwargs: dict[str, Any]) -> Any:
        del kwargs
        module = module_name_from_argv(argv)
        executable = Path(argv[0]).name.lower()
        if "--version" in argv:
            if module == "bandit" or executable.startswith("bandit"):
                return proc_result(0, "bandit 1.9.4\n", "")
            if module == "pip_audit" or executable.startswith("pip-audit"):
                return proc_result(0, "pip-audit 2.10.1\n", "")
            if module == "ruff" or executable.startswith("ruff"):
                return proc_result(0, "ruff 0.17.8\n", "")
            if module == "semgrep":
                return proc_result(1, "", "No module named semgrep")
            if executable.startswith("semgrep"):
                return proc_result(0, "semgrep 1.190.0\n", "")
            if executable.startswith("gitleaks"):
                return proc_result(0, "gitleaks 8.30.1\n", "")
            return proc_result(1, "", "missing")
        if len(argv) > 1 and argv[1] == "version" and executable.startswith("gitleaks"):
            return proc_result(0, "gitleaks 8.30.1\n", "")

        if module == "ruff" or executable.startswith("ruff"):
            payload = [
                {
                    "code": "F821",
                    "message": f"Undefined name; secret {combo}; {FAKE_PEM_BLOCK}",
                    "filename": app,
                    "location": {"row": 1, "column": 1},
                    "end_location": {"row": 1, "column": 5},
                    "fix": {"message": f"replace with {FAKE_DB_PASSWORD}"},
                    "url": "https://example.invalid",
                },
                {
                    "code": "F401",
                    "message": f"Unused; token {FAKE_GITHUB_TOKEN}",
                    "filename": app,
                    "location": {"row": 2, "column": 1},
                    "end_location": {"row": 2, "column": 5},
                    "url": "https://example.invalid",
                },
            ]
            return proc_result(1, json.dumps(payload), f"debug stderr {combo}")

        if module == "bandit" or executable.startswith("bandit"):
            report_path = argv_after(argv, "-o")
            if report_path is not None:
                report = {
                    "results": [
                        {
                            "test_id": "B105",
                            "test_name": "hardcoded_password_string",
                            "filename": app,
                            "line_number": 2,
                            "line_range": [2],
                            "issue_severity": "HIGH",
                            "issue_confidence": "HIGH",
                            "issue_text": f"Hardcoded password: {FAKE_DB_PASSWORD} / {combo}",
                            "code": f'DB_PASSWORD = "{FAKE_DB_PASSWORD}"',
                            "more_info": "https://example.invalid",
                        }
                    ],
                    "errors": [],
                }
                Path(report_path).write_text(json.dumps(report), encoding="utf-8")
            return proc_result(1, "", f"bandit stderr {combo}")

        if module == "pip_audit" or executable.startswith("pip-audit"):
            payload = {
                "dependencies": [
                    {
                        "name": "requests",
                        "version": "2.19.0",
                        "vulns": [
                            {
                                "id": "GHSA-FAKE-0001",
                                "fix_versions": ["2.20.0"],
                                "aliases": [],
                                "description": f"description {combo} {FAKE_PEM_BLOCK}",
                            }
                        ],
                    }
                ]
            }
            return proc_result(1, json.dumps(payload), f"pip-audit stderr {combo}")

        if executable.startswith("gitleaks"):
            report_path = argv_after(argv, "--report-path")
            if report_path is not None:
                stage_root = argv[2] if len(argv) > 2 else "."
                report = [
                    {
                        "RuleID": "vibecheck-aws-access-token",
                        "Description": f"RAW_GITLEAKS_DESCRIPTION_CANARY {combo}",
                        "StartLine": 1,
                        "EndLine": 1,
                        "Match": f"RAW_GITLEAKS_MATCH_CANARY {combo}",
                        "Secret": f"RAW_GITLEAKS_SECRET_CANARY {FAKE_AWS_KEY}",
                        "File": str(Path(stage_root) / "app.py"),
                        "SymlinkFile": f"RAW_GITLEAKS_SYMLINK_CANARY {FAKE_URL_CRED}",
                        "Commit": f"RAW_GITLEAKS_COMMIT_CANARY {FAKE_DB_PASSWORD}",
                        "Entropy": 4.2,
                        "Author": f"RAW_GITLEAKS_AUTHOR_CANARY {combo}",
                        "Email": f"RAW_GITLEAKS_EMAIL_CANARY {FAKE_GITHUB_TOKEN}",
                        "Date": "2024-01-01",
                        "Message": f"RAW_GITLEAKS_MESSAGE_CANARY {combo}",
                        "Tags": [f"RAW_GITLEAKS_TAGS_CANARY {combo}"],
                        "Fingerprint": f"RAW_GITLEAKS_FINGERPRINT_CANARY {FAKE_AWS_KEY}",
                    }
                ]
                Path(report_path).write_text(json.dumps(report), encoding="utf-8")
            return proc_result(
                1,
                f"RAW_GITLEAKS_STDOUT_CANARY {combo}",
                f"RAW_GITLEAKS_STDERR_CANARY {combo}",
            )

        if module == "semgrep" or executable.startswith("semgrep"):
            payload = {
                "results": [
                    {
                        "check_id": "vibecheck-py-verify-false",
                        "path": "app.py",
                        "start": {"line": 1, "col": 1, "offset": 0},
                        "end": {"line": 1, "col": 10, "offset": 9},
                        "extra": {
                            "message": f"RAW_SEMGREP_MESSAGE_CANARY {combo}",
                            "lines": f"RAW_SEMGREP_LINES_CANARY {combo}",
                            "metadata": {"source": f"RAW_SEMGREP_METADATA_CANARY {combo}"},
                            "fingerprint": f"RAW_SEMGREP_FINGERPRINT_CANARY {combo}",
                            "fix": f"RAW_SEMGREP_FIX_CANARY {combo}",
                            "severity": "ERROR",
                        },
                        "metavars": {
                            "$X": {"abstract_content": f"RAW_SEMGREP_METAVAR_CANARY {combo}"}
                        },
                        "fingerprint": f"RAW_SEMGREP_TOP_FINGERPRINT_CANARY {combo}",
                        "is_ignored": False,
                    }
                ],
                "errors": [],
                "RAW_SEMGREP_TOP_CANARY": f"top {combo}",
            }
            return proc_result(
                1,
                json.dumps(payload),
                f"RAW_SEMGREP_STDERR_CANARY {combo}",
            )

        return proc_result(1, "", "unexpected fake tool invocation")

    return FakeProc(handler)


def _assert_no_leaks(label: str, text: str) -> None:
    for value in LEAK_VALUES:
        assert value not in text, f"fake secret leaked into {label}: {value!r}"
    assert "SuperSecretPassword12345" not in text


def _assert_raw_canaries_absent(label: str, text: str) -> None:
    for canary in ALL_RAW_CANARIES:
        assert canary not in text, f"raw tool field leaked into {label}: {canary!r}"


def _assert_all_clean(label: str, text: str) -> None:
    _assert_no_leaks(label, text)
    _assert_raw_canaries_absent(label, text)


def _assert_outcome_leak_free(label: str, outcome: Any) -> None:
    dumped = repr(outcome)
    _assert_all_clean(label, dumped)
    _assert_all_clean(f"{label} reason", outcome.reason)
    _assert_all_clean(f"{label} note", outcome.note)
    for finding in outcome.raw_findings:
        finding_json = json.dumps(finding.__dict__, default=str, sort_keys=True)
        _assert_all_clean(f"{label} finding", repr(finding))
        _assert_all_clean(f"{label} finding json", finding_json)
        for key, value in finding.__dict__.items():
            if isinstance(value, str):
                _assert_all_clean(f"{label} finding.{key}", value)
            elif isinstance(value, dict):
                _assert_all_clean(f"{label} finding.{key}", json.dumps(value, default=str))


def _raw_gitleaks_entry(
    stage_root: Path,
    **overrides: object,
) -> dict[str, object]:
    combo = _raw_combo()
    entry: dict[str, object] = {
        "RuleID": "vibecheck-aws-access-token",
        "Description": f"RAW_GITLEAKS_DESCRIPTION_CANARY {combo}",
        "StartLine": 1,
        "EndLine": 2,
        "Match": f"RAW_GITLEAKS_MATCH_CANARY {combo}",
        "Secret": f"RAW_GITLEAKS_SECRET_CANARY {combo}",
        "File": str(stage_root / "app.py"),
        "SymlinkFile": f"RAW_GITLEAKS_SYMLINK_CANARY {combo}",
        "Commit": f"RAW_GITLEAKS_COMMIT_CANARY {combo}",
        "Entropy": 4.2,
        "Author": f"RAW_GITLEAKS_AUTHOR_CANARY {combo}",
        "Email": f"RAW_GITLEAKS_EMAIL_CANARY {combo}",
        "Date": "2024-01-01",
        "Message": f"RAW_GITLEAKS_MESSAGE_CANARY {combo}",
        "Tags": [f"RAW_GITLEAKS_TAGS_CANARY {combo}"],
        "Fingerprint": f"RAW_GITLEAKS_FINGERPRINT_CANARY {combo}",
    }
    entry.update(overrides)
    return entry


def _raw_gitleaks_bad_entry() -> dict[str, object]:
    combo = _raw_combo()
    return {
        "RuleID": "vibecheck-aws-access-token",
        "Description": f"RAW_GITLEAKS_DESCRIPTION_CANARY {combo}",
        "StartLine": 1,
        "Match": f"RAW_GITLEAKS_MATCH_CANARY {combo}",
        "Secret": f"RAW_GITLEAKS_SECRET_CANARY {combo}",
        "File": f"../RAW_GITLEAKS_FILE_CANARY {FAKE_AWS_KEY}/outside.py",
        "Message": f"RAW_GITLEAKS_MESSAGE_CANARY {combo}",
        "Tags": [f"RAW_GITLEAKS_TAGS_CANARY {combo}"],
        "Fingerprint": f"RAW_GITLEAKS_FINGERPRINT_CANARY {combo}",
    }


def _raw_semgrep_result(
    stage_root: Path,
    **overrides: object,
) -> dict[str, object]:
    combo = _raw_combo()
    entry: dict[str, object] = {
        "check_id": "vibecheck-py-verify-false",
        "path": str(stage_root / "app.py"),
        "start": {"line": 1, "col": 1, "offset": 0},
        "end": {"line": 2, "col": 10, "offset": 9},
        "extra": {
            "message": f"RAW_SEMGREP_MESSAGE_CANARY {combo}",
            "lines": f"RAW_SEMGREP_LINES_CANARY {combo}",
            "metadata": {"source": f"RAW_SEMGREP_METADATA_CANARY {combo}"},
            "fingerprint": f"RAW_SEMGREP_FINGERPRINT_CANARY {combo}",
            "fix": f"RAW_SEMGREP_FIX_CANARY {combo}",
            "severity": "ERROR",
        },
        "metavars": {"$X": {"abstract_content": f"RAW_SEMGREP_METAVAR_CANARY {combo}"}},
        "fingerprint": f"RAW_SEMGREP_TOP_FINGERPRINT_CANARY {combo}",
        "is_ignored": False,
    }
    entry.update(overrides)
    return entry


def _raw_semgrep_bad_result() -> dict[str, object]:
    combo = _raw_combo()
    return {
        "check_id": "vibecheck-py-verify-false",
        "path": f"../RAW_SEMGREP_PATH_CANARY {FAKE_AWS_KEY}/outside.py",
        "start": {"line": 1},
        "extra": {
            "message": f"RAW_SEMGREP_MESSAGE_CANARY {combo}",
            "lines": f"RAW_SEMGREP_LINES_CANARY {combo}",
            "fix": f"RAW_SEMGREP_FIX_CANARY {combo}",
        },
        "metavars": {"$X": {"abstract_content": f"RAW_SEMGREP_METAVAR_CANARY {combo}"}},
    }


def _raw_semgrep_error() -> dict[str, object]:
    combo = _raw_combo()
    return {
        "message": f"RAW_SEMGREP_ERROR_CANARY {combo}",
        "path": f"RAW_SEMGREP_ERROR_PATH_CANARY {FAKE_AWS_KEY}",
        "code": 2,
        "level": "error",
        "spans": [{"file": f"RAW_SEMGREP_SPAN_CANARY {combo}"}],
    }


def _semgrep_json(
    *,
    results: list[object] | None = None,
    errors: list[object] | None = None,
) -> str:
    return json.dumps(
        {
            "results": results or [],
            "errors": errors or [],
            "RAW_SEMGREP_TOP_CANARY": f"top {_raw_combo()}",
        }
    )


def _fake_gitleaks_proc(
    *,
    report_builder: Any = None,
    write_report: bool = True,
    result: Any = None,
) -> FakeProc:
    def handler(argv: list[str], kwargs: dict[str, Any]) -> Any:
        del kwargs
        executable = Path(argv[0]).name.lower()
        if executable.startswith("gitleaks") and len(argv) == 2 and argv[1] == "version":
            return proc_result(0, "gitleaks 8.30.1\n", "")
        if executable.startswith("gitleaks") and len(argv) > 2 and argv[1] == "dir":
            if write_report:
                stage_root = Path(argv[2])
                payload: Any = report_builder(stage_root) if report_builder is not None else []
                text = payload if isinstance(payload, str) else json.dumps(payload)
                report_path = argv_after(argv, "--report-path")
                assert report_path is not None
                Path(report_path).write_text(text, encoding="utf-8")
            if result is not None:
                return result
            combo = _raw_combo()
            return proc_result(
                1,
                f"RAW_GITLEAKS_STDOUT_CANARY {combo}",
                f"RAW_GITLEAKS_STDERR_CANARY {combo}",
            )
        return proc_result(1, "", "unexpected gitleaks invocation")

    return FakeProc(handler)


def _fake_semgrep_proc(scan_builder: Any) -> FakeProc:
    def handler(argv: list[str], kwargs: dict[str, Any]) -> Any:
        module = module_name_from_argv(argv)
        executable = Path(argv[0]).name.lower()
        if "--version" in argv:
            if module == "semgrep":
                return proc_result(1, "", "No module named semgrep")
            if executable.startswith("semgrep"):
                return proc_result(0, "semgrep 1.190.0\n", "")
            return proc_result(1, "", "missing")
        if len(argv) > 1 and argv[1] == "scan":
            return scan_builder(Path(kwargs["cwd"]))
        return proc_result(1, "", "unexpected semgrep invocation")

    return FakeProc(handler)


def _semgrep_scan_builder(
    *,
    results_builder: Any = None,
    errors_builder: Any = None,
    stdout: str | None = None,
    returncode: int = 1,
    timed_out: bool = False,
    truncated: bool = False,
) -> Any:
    def scan_builder(stage_root: Path) -> Any:
        if stdout is not None:
            text = stdout
        else:
            results = results_builder(stage_root) if results_builder is not None else []
            errors = errors_builder(stage_root) if errors_builder is not None else []
            text = _semgrep_json(results=results, errors=errors)
        return proc_result(
            returncode,
            text,
            f"RAW_SEMGREP_STDERR_CANARY {_raw_combo()}",
            timed_out=timed_out,
            truncated=truncated,
        )

    return scan_builder


def test_scan_masks_secrets_in_findings_terminal_and_json(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from vibecheck import proc
    from vibecheck.cli import main

    project = make_secret_project(tmp_path)
    fake_bin = make_fake_bin(tmp_path)
    monkeypatch.setenv("PATH", str(fake_bin))
    fake = make_secret_leaking_proc(project)
    monkeypatch.setattr(proc, "run", fake)
    before_digest = tree_digest(project)
    out_dir = tmp_path / "secret-out"

    rc = main(["scan", str(project), "--no-ai", "--json", "--output", str(out_dir)])

    captured = capsys.readouterr()
    assert rc == 0, captured.err
    json_path = out_dir / "findings.json"
    assert json_path.is_file()
    raw_json = json_path.read_text(encoding="utf-8")
    payload = json.loads(raw_json)

    files = collect_text_files(out_dir)
    _assert_all_clean("stdout", captured.out)
    _assert_all_clean("stderr", captured.err)
    _assert_all_clean("findings.json", raw_json)
    for name, text in files.items():
        _assert_all_clean(f"output file {name}", text)

    assert payload["scanned_folder"] == project.name
    assert str(project) not in raw_json
    assert str(tmp_path) not in raw_json
    assert str(project) not in captured.out
    assert str(project) not in captured.err

    checks = {check["tool"]: check for check in payload["checks"]}
    assert checks["gitleaks"]["status"] == "ran", checks["gitleaks"]
    assert checks["gitleaks"]["version"] == "8.30.1"
    assert checks["semgrep"]["status"] == "ran", checks["semgrep"]
    assert checks["semgrep"]["version"] == "1.190.0"

    findings = payload["findings"]
    rules = {finding["rule"] for finding in findings}
    assert {
        "ruff/F821",
        "ruff/F401",
        "bandit/B105",
        "pip-audit/vulnerable-dependency",
        "gitleaks/vibecheck-aws-access-token",
        "semgrep/vibecheck-py-verify-false",
    } <= rules

    b105 = next(finding for finding in findings if finding["rule"] == "bandit/B105")
    assert b105["snippet"]
    assert FAKE_DB_PASSWORD not in b105["snippet"]
    assert "[REDACTED]" in b105["snippet"] or "*" in b105["snippet"]

    for rule, secret in (
        ("ruff/F821", FAKE_AWS_KEY),
        ("gitleaks/vibecheck-aws-access-token", FAKE_AWS_KEY),
        ("semgrep/vibecheck-py-verify-false", FAKE_AWS_KEY),
    ):
        finding = next(finding for finding in findings if finding["rule"] == rule)
        assert finding["snippet"]
        assert secret not in finding["snippet"]
        assert "[REDACTED]" in finding["snippet"] or "*" in finding["snippet"]

    for finding in findings:
        assert not finding["file"].startswith("/")
        _assert_all_clean(f"finding {finding['rule']} fields", json.dumps(finding))
        for key, value in finding.items():
            if isinstance(value, str):
                _assert_all_clean(f"finding {finding['rule']}.{key}", value)

    # Raw tool text (messages/code/descriptions/stderr) was discarded, not shown.
    stdout_lower = captured.out.lower()
    assert "all clean" not in stdout_lower
    assert "static checks only" in stdout_lower
    assert tree_digest(project) == before_digest


def test_tool_failure_paths_do_not_echo_secret_stderr(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from vibecheck import proc
    from vibecheck.cli import main

    project = make_secret_project(tmp_path)
    fake_bin = make_fake_bin(tmp_path)
    monkeypatch.setenv("PATH", str(fake_bin))
    combo = " ".join(
        (FAKE_AWS_KEY, FAKE_DB_PASSWORD, FAKE_GITHUB_TOKEN, FAKE_URL_PASSWORD, FAKE_PEM_BLOCK)
    )

    def handler(argv: list[str], kwargs: dict[str, Any]) -> Any:
        del kwargs
        module = module_name_from_argv(argv)
        executable = Path(argv[0]).name.lower()
        if "--version" in argv:
            if module == "bandit" or executable.startswith("bandit"):
                return proc_result(0, "bandit 1.9.4\n", "")
            if module == "pip_audit" or executable.startswith("pip-audit"):
                return proc_result(0, "pip-audit 2.10.1\n", "")
            if module == "ruff" or executable.startswith("ruff"):
                return proc_result(0, "ruff 0.17.8\n", "")
            if module == "semgrep":
                return proc_result(1, "", "No module named semgrep")
            if executable.startswith("semgrep"):
                return proc_result(0, "semgrep 1.190.0\n", "")
            if executable.startswith("gitleaks"):
                return proc_result(0, "gitleaks 8.30.1\n", "")
            return proc_result(1, "", "missing")
        if len(argv) > 1 and argv[1] == "version" and executable.startswith("gitleaks"):
            return proc_result(0, "gitleaks 8.30.1\n", "")
        if module == "ruff" or executable.startswith("ruff"):
            return proc_result(2, f"garbage {combo}", f"Traceback: {combo}")
        if module == "bandit" or executable.startswith("bandit"):
            report_path = argv_after(argv, "-o")
            if report_path is not None:
                report = {
                    "results": [],
                    "errors": [f"bandit error {combo}"],
                }
                Path(report_path).write_text(json.dumps(report), encoding="utf-8")
            return proc_result(1, f"raw {combo}", f"bandit stderr {combo}")
        if module == "pip_audit" or executable.startswith("pip-audit"):
            return proc_result(
                -9,
                f"raw {combo}",
                f"pip-audit stderr {combo}",
                timed_out=True,
            )
        if executable.startswith("gitleaks"):
            report_path = argv_after(argv, "--report-path")
            if report_path is not None:
                malformed = [
                    {
                        "RuleID": "vibecheck-aws-access-token",
                        "Description": f"RAW_GITLEAKS_DESCRIPTION_CANARY {combo}",
                        "StartLine": 1,
                        "Match": f"RAW_GITLEAKS_MATCH_CANARY {combo}",
                        "Secret": f"RAW_GITLEAKS_SECRET_CANARY {combo}",
                        "File": f"../RAW_GITLEAKS_FILE_CANARY {FAKE_AWS_KEY}/outside.py",
                        "Message": f"RAW_GITLEAKS_MESSAGE_CANARY {combo}",
                        "Tags": [f"RAW_GITLEAKS_TAGS_CANARY {combo}"],
                        "Fingerprint": f"RAW_GITLEAKS_FINGERPRINT_CANARY {combo}",
                    }
                ]
                Path(report_path).write_text(json.dumps(malformed), encoding="utf-8")
            return proc_result(
                1,
                f"RAW_GITLEAKS_STDOUT_CANARY {combo}",
                f"RAW_GITLEAKS_STDERR_CANARY {combo}",
            )
        if module == "semgrep" or executable.startswith("semgrep"):
            payload = {
                "results": [
                    {
                        "check_id": "vibecheck-py-verify-false",
                        "path": "app.py",
                        "start": {"line": 1, "col": 1, "offset": 0},
                        "extra": {
                            "message": f"RAW_SEMGREP_MESSAGE_CANARY {combo}",
                            "lines": f"RAW_SEMGREP_LINES_CANARY {combo}",
                            "metadata": {"source": f"RAW_SEMGREP_METADATA_CANARY {combo}"},
                            "fingerprint": f"RAW_SEMGREP_FINGERPRINT_CANARY {combo}",
                            "fix": f"RAW_SEMGREP_FIX_CANARY {combo}",
                            "severity": "ERROR",
                        },
                        "metavars": {
                            "$X": {"abstract_content": f"RAW_SEMGREP_METAVAR_CANARY {combo}"}
                        },
                        "fingerprint": f"RAW_SEMGREP_TOP_FINGERPRINT_CANARY {combo}",
                        "is_ignored": False,
                    }
                ],
                "errors": [
                    {
                        "message": f"RAW_SEMGREP_ERROR_CANARY {combo}",
                        "path": f"RAW_SEMGREP_ERROR_PATH_CANARY {combo}",
                        "spans": [{"file": f"RAW_SEMGREP_SPAN_CANARY {combo}"}],
                    }
                ],
                "RAW_SEMGREP_TOP_CANARY": combo,
            }
            return proc_result(
                1,
                json.dumps(payload),
                f"RAW_SEMGREP_STDERR_CANARY {combo}",
            )
        return proc_result(1, "", "unexpected fake tool invocation")

    fake = FakeProc(handler)
    monkeypatch.setattr(proc, "run", fake)
    out_dir = tmp_path / "secret-fail-out"

    try:
        rc = main(["scan", str(project), "--no-ai", "--json", "--output", str(out_dir)])
    except BaseException as exc:  # pragma: no cover - defensive leak check
        _assert_all_clean("exception", f"{type(exc).__name__}: {exc}")
        raise

    captured = capsys.readouterr()
    assert rc == 0, captured.err
    json_path = out_dir / "findings.json"
    assert json_path.is_file()
    raw_json = json_path.read_text(encoding="utf-8")
    payload = json.loads(raw_json)
    _assert_all_clean("stdout", captured.out)
    _assert_all_clean("stderr", captured.err)
    _assert_all_clean("findings.json", raw_json)
    for name, text in collect_text_files(out_dir).items():
        _assert_all_clean(f"output file {name}", text)

    checks = {check["tool"]: check for check in payload["checks"]}
    expected_failures = {
        "ruff": ("unexpected_exit", "Ruff ended with an unexpected error."),
        "bandit": (
            "tool_errors",
            "Bandit reported errors for some files, so this check is incomplete.",
        ),
        "pip-audit": ("timeout", "pip-audit did not finish in time."),
        "gitleaks": (
            "malformed_output",
            "Gitleaks returned some results that VibeCheck could not read.",
        ),
        "semgrep": (
            "tool_errors",
            "Semgrep reported errors for some files, so this check is incomplete.",
        ),
    }
    for tool, (reason_code, reason) in expected_failures.items():
        assert checks[tool]["status"] == "failed", checks[tool]
        assert checks[tool]["reason_code"] == reason_code, checks[tool]
        assert checks[tool]["reason"] == reason, checks[tool]
        _assert_all_clean(f"{tool} reason", checks[tool]["reason"])
    assert payload["summary"]["complete"] is False
    assert payload["summary"]["checks"]["failed"] == len(expected_failures)
    assert str(project) not in raw_json
    assert str(project) not in captured.out
    assert str(project) not in captured.err
    for finding in payload["findings"]:
        assert not finding["file"].startswith("/")
        _assert_all_clean(f"failure-path finding {finding['rule']}", json.dumps(finding))


def test_gitleaks_runner_never_leaks_raw_fields_or_failed_reports(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from vibecheck import proc
    from vibecheck.detect import detect_project
    from vibecheck.models import CheckStatus
    from vibecheck.runners import gitleaks

    project_dir = make_secret_project(tmp_path)
    project = detect_project(project_dir)
    before_digest = tree_digest(project_dir)
    fake_bin = make_fake_bin(tmp_path)
    monkeypatch.setenv("PATH", str(fake_bin))
    sandbox = tmp_path / "gitleaks-sandbox"

    monkeypatch.setattr(
        proc,
        "run",
        _fake_gitleaks_proc(report_builder=lambda stage: [_raw_gitleaks_entry(stage)]),
    )
    outcome = gitleaks.run(project, sandbox, offline=True)
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("", "")
    assert outcome.status is CheckStatus.RAN
    assert outcome.version == "8.30.1"
    assert outcome.reason_code == ""
    assert outcome.reason == ""
    assert [(f.rule, f.file, f.line, f.end_line) for f in outcome.raw_findings] == [
        ("gitleaks/vibecheck-aws-access-token", "app.py", 1, 2)
    ]
    finding = outcome.raw_findings[0]
    assert finding.snippet
    assert FAKE_AWS_KEY not in finding.snippet
    assert "[REDACTED]" in finding.snippet or "*" in finding.snippet
    _assert_outcome_leak_free("gitleaks ran", outcome)
    assert str(sandbox) not in repr(outcome)
    assert collect_text_files(sandbox) == {}
    assert not (sandbox / "stage-gitleaks").exists()
    assert not (sandbox / "gitleaks.json").exists()
    assert not (sandbox / "empty-gitleaks-ignore").exists()

    combo = _raw_combo()
    raw_stdout = f"RAW_GITLEAKS_STDOUT_CANARY {combo}"
    raw_stderr = f"RAW_GITLEAKS_STDERR_CANARY {combo}"
    failure_cases: list[tuple[str, FakeProc, CheckStatus, str, str, int]] = [
        (
            "malformed_entry",
            _fake_gitleaks_proc(
                report_builder=lambda stage: [
                    _raw_gitleaks_entry(stage),
                    _raw_gitleaks_bad_entry(),
                ],
                result=proc_result(1, raw_stdout, raw_stderr),
            ),
            CheckStatus.FAILED,
            "malformed_output",
            "Gitleaks returned some results that VibeCheck could not read.",
            1,
        ),
        (
            "invalid_report_json",
            _fake_gitleaks_proc(
                report_builder=lambda stage: f"not json RAW_GITLEAKS_JSON_CANARY {combo}",
                result=proc_result(1, raw_stdout, raw_stderr),
            ),
            CheckStatus.FAILED,
            "invalid_output",
            "Gitleaks returned output that VibeCheck could not read.",
            0,
        ),
        (
            "missing_report",
            _fake_gitleaks_proc(
                write_report=False,
                result=proc_result(1, raw_stdout, raw_stderr),
            ),
            CheckStatus.FAILED,
            "missing_output",
            "Gitleaks did not write a report VibeCheck could read.",
            0,
        ),
        (
            "timeout",
            _fake_gitleaks_proc(
                report_builder=lambda stage: [_raw_gitleaks_entry(stage)],
                result=proc_result(1, raw_stdout, raw_stderr, timed_out=True),
            ),
            CheckStatus.FAILED,
            "timeout",
            "Gitleaks did not finish in time.",
            1,
        ),
        (
            "truncated",
            _fake_gitleaks_proc(
                report_builder=lambda stage: [_raw_gitleaks_entry(stage)],
                result=proc_result(0, raw_stdout, raw_stderr, truncated=True),
            ),
            CheckStatus.FAILED,
            "invalid_output",
            "Gitleaks returned more output than VibeCheck can read safely.",
            1,
        ),
    ]
    for (
        label,
        fake,
        expected_status,
        expected_code,
        expected_reason,
        expected_findings,
    ) in failure_cases:
        monkeypatch.setattr(proc, "run", fake)
        outcome = gitleaks.run(project, sandbox, offline=False)
        captured = capsys.readouterr()
        assert (captured.out, captured.err) == ("", ""), label
        assert outcome.status is expected_status, label
        assert outcome.reason_code == expected_code, label
        assert outcome.reason == expected_reason, label
        assert outcome.version == "8.30.1", label
        assert len(outcome.raw_findings) == expected_findings, label
        _assert_outcome_leak_free(f"gitleaks {label}", outcome)
        assert str(sandbox) not in repr(outcome), label
        assert collect_text_files(sandbox) == {}, label
        assert not (sandbox / "stage-gitleaks").exists(), label
        assert not (sandbox / "gitleaks.json").exists(), label
        assert not (sandbox / "empty-gitleaks-ignore").exists(), label
    assert tree_digest(project_dir) == before_digest


def test_semgrep_runner_never_leaks_raw_fields_or_failed_reports(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from vibecheck import proc
    from vibecheck.detect import detect_project
    from vibecheck.models import CheckStatus
    from vibecheck.runners import semgrep

    project_dir = make_secret_project(tmp_path)
    project = detect_project(project_dir)
    before_digest = tree_digest(project_dir)
    fake_bin = make_fake_bin(tmp_path)
    monkeypatch.setenv("PATH", str(fake_bin))
    sandbox = tmp_path / "semgrep-sandbox"

    ran_scan = _semgrep_scan_builder(results_builder=lambda stage: [_raw_semgrep_result(stage)])
    monkeypatch.setattr(proc, "run", _fake_semgrep_proc(ran_scan))
    outcome = semgrep.run(project, sandbox, offline=True)
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("", "")
    assert outcome.status is CheckStatus.RAN
    assert outcome.version == "1.190.0"
    assert outcome.reason_code == ""
    assert outcome.reason == ""
    assert [(f.rule, f.file, f.line, f.end_line) for f in outcome.raw_findings] == [
        ("semgrep/vibecheck-py-verify-false", "app.py", 1, 2)
    ]
    finding = outcome.raw_findings[0]
    assert finding.snippet
    assert FAKE_AWS_KEY not in finding.snippet
    assert "[REDACTED]" in finding.snippet or "*" in finding.snippet
    _assert_outcome_leak_free("semgrep ran", outcome)
    assert str(sandbox) not in repr(outcome)
    assert collect_text_files(sandbox) == {}
    assert not (sandbox / "stage-semgrep").exists()

    combo = _raw_combo()
    failure_cases: list[tuple[str, FakeProc, str, str, int]] = [
        (
            "tool_errors",
            _fake_semgrep_proc(
                _semgrep_scan_builder(
                    results_builder=lambda stage: [_raw_semgrep_result(stage)],
                    errors_builder=lambda stage: [_raw_semgrep_error()],
                )
            ),
            "tool_errors",
            "Semgrep reported errors for some files, so this check is incomplete.",
            1,
        ),
        (
            "malformed_entry",
            _fake_semgrep_proc(
                _semgrep_scan_builder(
                    results_builder=lambda stage: [
                        _raw_semgrep_result(stage),
                        _raw_semgrep_bad_result(),
                    ],
                )
            ),
            "malformed_output",
            "Semgrep returned some results that VibeCheck could not read.",
            1,
        ),
        (
            "malformed_precedence",
            _fake_semgrep_proc(
                _semgrep_scan_builder(
                    results_builder=lambda stage: [
                        _raw_semgrep_result(stage),
                        _raw_semgrep_bad_result(),
                    ],
                    errors_builder=lambda stage: [_raw_semgrep_error()],
                )
            ),
            "malformed_output",
            "Semgrep returned some results that VibeCheck could not read.",
            1,
        ),
        (
            "invalid_json",
            _fake_semgrep_proc(
                _semgrep_scan_builder(stdout=f"not json RAW_SEMGREP_JSON_CANARY {combo}")
            ),
            "invalid_output",
            "Semgrep returned output that VibeCheck could not read.",
            0,
        ),
        (
            "empty_stdout",
            _fake_semgrep_proc(_semgrep_scan_builder(stdout="")),
            "invalid_output",
            "Semgrep returned output that VibeCheck could not read.",
            0,
        ),
        (
            "timeout",
            _fake_semgrep_proc(
                _semgrep_scan_builder(
                    results_builder=lambda stage: [_raw_semgrep_result(stage)],
                    timed_out=True,
                )
            ),
            "timeout",
            "Semgrep did not finish in time.",
            1,
        ),
        (
            "truncated",
            _fake_semgrep_proc(
                _semgrep_scan_builder(
                    results_builder=lambda stage: [_raw_semgrep_result(stage)],
                    returncode=0,
                    truncated=True,
                )
            ),
            "invalid_output",
            "Semgrep returned more output than VibeCheck can read safely.",
            1,
        ),
    ]
    for label, fake, expected_code, expected_reason, expected_findings in failure_cases:
        monkeypatch.setattr(proc, "run", fake)
        outcome = semgrep.run(project, sandbox, offline=False)
        captured = capsys.readouterr()
        assert (captured.out, captured.err) == ("", ""), label
        assert outcome.status is CheckStatus.FAILED, label
        assert outcome.reason_code == expected_code, label
        assert outcome.reason == expected_reason, label
        assert outcome.version == "1.190.0", label
        assert len(outcome.raw_findings) == expected_findings, label
        _assert_outcome_leak_free(f"semgrep {label}", outcome)
        assert str(sandbox) not in repr(outcome), label
        assert collect_text_files(sandbox) == {}, label
        assert not (sandbox / "stage-semgrep").exists(), label
    assert tree_digest(project_dir) == before_digest


def test_masking_helpers_redact_synthetic_secret_shapes() -> None:
    from vibecheck import masking

    samples = [
        f'DB_PASSWORD = "{FAKE_DB_PASSWORD}"',
        f'AWS_ACCESS_KEY_ID = "{FAKE_AWS_KEY}"',
        f'GITHUB_TOKEN = "{FAKE_GITHUB_TOKEN}"',
        f'URL = "{FAKE_URL_CRED}"',
        FAKE_PEM_BLOCK,
        f"error text carrying {FAKE_AWS_KEY} and {FAKE_DB_PASSWORD} and {FAKE_GITHUB_TOKEN}",
    ]
    for raw in samples:
        masked = masking.mask_line(raw)
        _assert_no_leaks("mask_line", masked)
        if raw.strip():
            assert masked != raw
        assert "[REDACTED]" in masked or "*" in masked or masked == ""
    masked_path = masking.mask_path(f"/home/someone/{FAKE_GITHUB_TOKEN}.py")
    assert FAKE_GITHUB_TOKEN not in masked_path
    sanitized = masking.sanitize_text(masking.mask_secrets(f"\x1b[31m{FAKE_DB_PASSWORD}\x1b[0m"))
    _assert_no_leaks("sanitize_text(mask_secrets)", sanitized)
    assert "\x1b" not in sanitized
    assert masking.mask_secrets(f"\x1b[31m{FAKE_DB_PASSWORD}\x1b[0m") != FAKE_DB_PASSWORD
