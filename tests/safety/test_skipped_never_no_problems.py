"""Safety tests: skipped or failed checks are never reported as clean."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from tests.helpers import (
    FakeProc,
    argv_after,
    assert_no_unqualified_clean_claim,
    module_name_from_argv,
    proc_result,
)

SCANNER_ORDER = [
    "ruff",
    "bandit",
    "pip-audit",
    "eslint",
    "npm-audit",
    "semgrep",
    "gitleaks",
]


def make_project(tmp_path: Path, name: str = "skipper") -> Path:
    project = tmp_path / name
    project.mkdir()
    (project / "app.py").write_text("import os\n\ndef run():\n    return 1\n", encoding="utf-8")
    (project / "requirements.txt").write_text("requests==2.19.0\n", encoding="utf-8")
    return project


def make_fake_bin(tmp_path: Path) -> Path:
    fake_bin = tmp_path / "fake-bin"
    fake_bin.mkdir(exist_ok=True)
    for name in ("ruff", "ruff.exe"):
        path = fake_bin / name
        path.write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
        path.chmod(0o755)
    return fake_bin


def _isolated_path(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, *, with_ruff: bool) -> Path:
    bin_dir = make_fake_bin(tmp_path) if with_ruff else tmp_path / "empty-bin"
    bin_dir.mkdir(exist_ok=True)
    monkeypatch.setenv("PATH", str(bin_dir))
    return bin_dir


def _load_payload(out_dir: Path) -> dict[str, Any]:
    path = out_dir / "findings.json"
    assert path.is_file()
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(payload, dict)
    return payload


def _assert_check_order(payload: dict[str, Any]) -> None:
    checks = payload["checks"]
    assert [check["tool"] for check in checks[:7]] == SCANNER_ORDER
    assert [check["kind"] for check in checks[:7]] == ["scanner"] * 7
    assert [check["tool"] for check in checks[7:]] == [f"own/C{i}" for i in range(1, 10)]
    assert [check["kind"] for check in checks[7:]] == ["check"] * 9
    assert len(checks) == 16


def _assert_honest(stdout: str, payload: dict[str, Any], *, zero_findings: bool) -> None:
    stdout_lower = stdout.lower()
    payload_text = json.dumps(payload).lower()
    assert "all clean" not in stdout_lower
    assert "all clean" not in payload_text
    assert_no_unqualified_clean_claim(stdout, incomplete=True)
    assert payload["summary"]["complete"] is False
    counts = payload["summary"]["checks"]
    assert counts["not_run"] == counts["skipped"] + counts["failed"]
    not_run = counts["not_run"]
    assert not_run >= 1
    assert re.search(rf"\b{not_run}\s+checks?\s+did not run\b", stdout_lower), stdout
    assert "static checks only" in stdout_lower
    assert "cannot prove" in stdout_lower
    if zero_findings:
        assert payload["findings"] == []
        assert "checks that ran" in stdout_lower


def test_missing_tools_and_offline_pip_audit_are_reported_honestly(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from vibecheck import proc
    from vibecheck.cli import main

    _isolated_path(monkeypatch, tmp_path, with_ruff=False)
    project = make_project(tmp_path)
    calls: list[list[str]] = []

    def handler(argv: list[str], kwargs: dict[str, Any]) -> Any:
        del kwargs
        calls.append(list(argv))
        # Every resolution/version probe fails: tools are missing.
        return proc_result(1, "", "not installed")

    fake = FakeProc(handler)
    monkeypatch.setattr(proc, "run", fake)
    out_dir = tmp_path / "out-missing"

    rc = main(
        [
            "scan",
            str(project),
            "--no-ai",
            "--offline",
            "--json",
            "--output",
            str(out_dir),
        ]
    )
    captured = capsys.readouterr()

    assert rc == 0, captured.err
    payload = _load_payload(out_dir)
    _assert_check_order(payload)
    checks = {check["tool"]: check for check in payload["checks"]}

    assert checks["ruff"]["status"] == "skipped"
    assert checks["ruff"]["reason_code"] == "tool_missing"
    assert checks["bandit"]["status"] == "skipped"
    assert checks["bandit"]["reason_code"] == "tool_missing"
    assert checks["pip-audit"]["status"] == "skipped"
    assert checks["pip-audit"]["reason_code"] == "offline"
    assert "offline" in checks["pip-audit"]["reason"].lower()
    assert checks["eslint"]["status"] == "not_applicable"
    assert checks["eslint"]["reason_code"] == "no_javascript"
    assert checks["npm-audit"]["status"] == "not_applicable"
    assert checks["npm-audit"]["reason_code"] == "no_javascript"
    assert checks["semgrep"]["status"] == "skipped"
    assert checks["gitleaks"]["status"] == "skipped"
    for index in range(1, 10):
        assert checks[f"own/C{index}"]["status"] == "skipped"
        assert checks[f"own/C{index}"]["reason_code"] == "not_implemented_yet"

    counts = payload["summary"]["checks"]
    assert counts["ran"] == 0
    assert counts["failed"] == 0
    assert counts["not_applicable"] == 2
    assert counts["skipped"] == 14
    assert counts["not_run"] == 14
    assert payload["summary"]["total"] == 0

    _assert_honest(captured.out, payload, zero_findings=True)
    for label in ("Ruff", "Bandit", "pip-audit", "ESLint", "npm audit", "Semgrep", "Gitleaks"):
        assert label in captured.out
    assert "skipped" in captured.out.lower()
    assert "not needed" in captured.out.lower()
    # pip-audit offline must not even resolve/probe the pip-audit tool.
    assert not any("pip_audit" in arg or "pip-audit" in arg for call in calls for arg in call)
    assert not any(
        "pip_audit" in arg or "pip-audit" in arg for call in fake.calls for arg in call.argv
    )


def test_offline_pip_audit_skipped_even_when_tool_present_without_spawning(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from vibecheck import proc
    from vibecheck.cli import main

    _isolated_path(monkeypatch, tmp_path, with_ruff=False)
    project = make_project(tmp_path)
    probed_modules: list[str | None] = []

    def handler(argv: list[str], kwargs: dict[str, Any]) -> Any:
        del kwargs
        module = module_name_from_argv(argv)
        probed_modules.append(module)
        if "--version" in argv and module == "bandit":
            return proc_result(0, "bandit 1.9.4\n", "")
        if "--version" in argv and (module == "pip_audit" or "pip-audit" in argv[0]):
            return proc_result(0, "pip-audit 2.10.1\n", "")
        if module == "bandit":
            report = argv_after(argv, "-o")
            if report:
                Path(report).write_text(json.dumps({"results": [], "errors": []}), encoding="utf-8")
            return proc_result(0, "", "")
        return proc_result(1, "", "missing")

    fake = FakeProc(handler)
    monkeypatch.setattr(proc, "run", fake)
    out_dir = tmp_path / "out-offline-present"

    rc = main(
        [
            "scan",
            str(project),
            "--no-ai",
            "--offline",
            "--json",
            "--output",
            str(out_dir),
        ]
    )
    captured = capsys.readouterr()

    assert rc == 0, captured.err
    payload = _load_payload(out_dir)
    checks = {check["tool"]: check for check in payload["checks"]}
    assert checks["pip-audit"]["status"] == "skipped"
    assert checks["pip-audit"]["reason_code"] == "offline"
    assert checks["bandit"]["status"] == "ran"
    assert checks["ruff"]["status"] == "skipped"
    assert "pip_audit" not in probed_modules
    assert not any(
        module_name_from_argv(call.argv) == "pip_audit"
        or Path(call.argv[0]).name.lower().startswith("pip-audit")
        for call in fake.calls
    )
    _assert_check_order(payload)
    _assert_honest(captured.out, payload, zero_findings=True)


def test_timeout_fails_checks_never_clean(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from vibecheck import proc
    from vibecheck.cli import main

    _isolated_path(monkeypatch, tmp_path, with_ruff=True)
    project = make_project(tmp_path)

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
        return proc_result(-9, "", "timed out", timed_out=True)

    fake = FakeProc(handler)
    monkeypatch.setattr(proc, "run", fake)
    out_dir = tmp_path / "out-timeout"

    rc = main(["scan", str(project), "--no-ai", "--json", "--output", str(out_dir)])
    captured = capsys.readouterr()

    assert rc == 0, captured.err
    payload = _load_payload(out_dir)
    _assert_check_order(payload)
    checks = {check["tool"]: check for check in payload["checks"]}
    for tool in ("ruff", "bandit", "pip-audit"):
        assert checks[tool]["status"] == "failed", checks[tool]
        assert checks[tool]["reason_code"], checks[tool]
        assert checks[tool]["reason"]
        assert "time" in (checks[tool]["reason"] + checks[tool]["reason_code"]).lower()
    counts = payload["summary"]["checks"]
    assert counts["failed"] == 3
    assert counts["ran"] == 0
    assert payload["summary"]["total"] == 0
    assert payload["summary"]["complete"] is False
    _assert_honest(captured.out, payload, zero_findings=True)
    assert "failed" in captured.out.lower()


def test_partial_and_malformed_output_fails_but_keeps_valid_findings(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from vibecheck import proc
    from vibecheck.cli import main

    _isolated_path(monkeypatch, tmp_path, with_ruff=True)
    project = make_project(tmp_path)
    app = str(project / "app.py")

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
        if module == "ruff" or executable.startswith("ruff"):
            payload = [
                {
                    "code": "F401",
                    "filename": app,
                    "location": {"row": 1, "column": 1},
                    "end_location": {"row": 1, "column": 5},
                },
                {"code": 123, "filename": app},
            ]
            return proc_result(1, json.dumps(payload), "")
        if module == "bandit" or executable.startswith("bandit"):
            report_path = argv_after(argv, "-o")
            assert report_path is not None
            report = {
                "results": [
                    {
                        "test_id": "B110",
                        "filename": app,
                        "line_number": 3,
                        "line_range": [3],
                        "issue_severity": "MEDIUM",
                        "issue_confidence": "HIGH",
                        "issue_text": "try_except_pass",
                    }
                ],
                "errors": ["one file could not be parsed"],
            }
            Path(report_path).write_text(json.dumps(report), encoding="utf-8")
            return proc_result(1, "", "")
        if module == "pip_audit" or executable.startswith("pip-audit"):
            payload = {
                "dependencies": [
                    {
                        "name": "requests",
                        "version": "2.19.0",
                        "skip_reason": "unsupported entry",
                    }
                ]
            }
            return proc_result(0, json.dumps(payload), "")
        return proc_result(1, "", "unexpected fake tool invocation")

    fake = FakeProc(handler)
    monkeypatch.setattr(proc, "run", fake)
    out_dir = tmp_path / "out-partial"

    rc = main(["scan", str(project), "--no-ai", "--json", "--output", str(out_dir)])
    captured = capsys.readouterr()

    assert rc == 0, captured.err
    payload = _load_payload(out_dir)
    _assert_check_order(payload)
    checks = {check["tool"]: check for check in payload["checks"]}
    assert checks["ruff"]["status"] == "failed"
    assert checks["ruff"]["reason_code"] == "malformed_output"
    assert checks["bandit"]["status"] == "failed"
    assert checks["bandit"]["reason_code"]
    assert checks["pip-audit"]["status"] == "failed"
    assert checks["pip-audit"]["reason_code"] in {"partial_output", "invalid_output"}
    for tool in ("ruff", "bandit", "pip-audit"):
        assert checks[tool]["reason"]
        assert checks[tool]["status"] not in {"ran", "skipped"}

    counts = payload["summary"]["checks"]
    assert counts["failed"] == 3
    assert counts["ran"] == 0
    assert payload["summary"]["complete"] is False
    rules = {finding["rule"] for finding in payload["findings"]}
    assert "ruff/F401" in rules
    assert "bandit/B110" in rules
    assert payload["summary"]["total"] == len(payload["findings"])
    _assert_honest(captured.out, payload, zero_findings=False)
    assert "failed" in captured.out.lower()


def test_unexpected_exit_without_valid_output_fails_not_clean(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from vibecheck import proc
    from vibecheck.cli import main

    _isolated_path(monkeypatch, tmp_path, with_ruff=True)
    project = make_project(tmp_path)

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
        return proc_result(2, "", "tool exploded")

    fake = FakeProc(handler)
    monkeypatch.setattr(proc, "run", fake)
    out_dir = tmp_path / "out-crash"

    rc = main(["scan", str(project), "--no-ai", "--json", "--output", str(out_dir)])
    captured = capsys.readouterr()

    assert rc == 0, captured.err
    payload = _load_payload(out_dir)
    checks = {check["tool"]: check for check in payload["checks"]}
    for tool in ("ruff", "bandit", "pip-audit"):
        assert checks[tool]["status"] == "failed", checks[tool]
        assert checks[tool]["reason_code"] != ""
        assert checks[tool]["reason"]
    assert payload["summary"]["checks"]["failed"] == 3
    assert payload["summary"]["total"] == 0
    assert payload["summary"]["complete"] is False
    _assert_honest(captured.out, payload, zero_findings=True)
    # Raw tool error text is never echoed.
    assert "tool exploded" not in captured.out
    assert "tool exploded" not in json.dumps(payload)
