"""Tests for the v2 CLI surface and deterministic exit codes."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from click.testing import CliRunner

from vibecheck.cli import main

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "core"
PROJECT = FIXTURES / "interactive-project"
BAD_CONFIG = FIXTURES / "bad-config.toml"


@pytest.fixture(autouse=True)
def no_external_runners(monkeypatch):
    monkeypatch.setattr("vibecheck.engine.default_runners", lambda: ())


def invoke(*args: str):
    return CliRunner(mix_stderr=False).invoke(main, list(args))


def test_help_lists_every_command_and_flag():
    top = invoke("--help")
    assert top.exit_code == 0
    for command in ("scan", "verify", "doctor", "rules", "mcp"):
        assert command in top.stdout

    scan_help = invoke("scan", "--help")
    for flag in (
        "--offline",
        "--fail-on",
        "--json",
        "--sarif",
        "--prompt-bundle",
        "--out",
        "--html",
        "--open",
        "--config",
        "--include",
        "--exclude",
        "--no-cache",
        "--workers",
        "--runner-timeout",
        "--ai",
        "--ai-dry-run",
        "--ai-max-files",
    ):
        assert flag in scan_help.stdout
    assert "--no-ai" not in scan_help.stdout

    verify_help = invoke("verify", "--help")
    assert "--against" in verify_help.stdout
    assert "--git-base" in verify_help.stdout


def test_no_ai_option_is_removed():
    result = invoke("scan", str(PROJECT), "--no-ai")

    assert result.exit_code == 2


def test_fail_on_threshold_controls_the_exit_code():
    failing = invoke("scan", str(PROJECT), "--offline", "--fail-on", "fix_now")
    passing = invoke("scan", str(PROJECT), "--offline", "--fail-on", "none")

    assert failing.exit_code == 1
    assert passing.exit_code == 0


def test_invalid_config_exits_2():
    result = invoke("scan", str(PROJECT), "--offline", "--config", str(BAD_CONFIG))

    assert result.exit_code == 2


def test_missing_output_directory_exits_2(tmp_path):
    target = tmp_path / "out" / "report.json"

    result = invoke(
        "scan",
        str(PROJECT),
        "--offline",
        "--fail-on",
        "none",
        "--json",
        str(target),
    )

    assert result.exit_code == 2
    assert not target.exists()


def test_output_path_that_is_a_directory_exits_2(tmp_path):
    result = invoke(
        "scan",
        str(PROJECT),
        "--offline",
        "--fail-on",
        "none",
        "--json",
        str(tmp_path),
    )

    assert result.exit_code == 2


def test_no_output_files_are_written_without_flags(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.py").write_text('DB_PASSWORD = "a-very-real-looking-password"\n', encoding="utf-8")

    result = invoke("scan", str(project), "--offline", "--fail-on", "none")

    assert result.exit_code == 0
    assert not (project / "vibecheck-report.html").exists()
    assert not (project / "findings.json").exists()
    assert not (Path.cwd() / "vibecheck-report.html").exists()


def test_explicit_output_inside_target_is_allowed_with_warning(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.py").write_text('DB_PASSWORD = "a-very-real-looking-password"\n', encoding="utf-8")
    output = project / "report.json"

    result = invoke(
        "scan",
        str(project),
        "--offline",
        "--fail-on",
        "none",
        "--json",
        str(output),
    )

    assert result.exit_code == 0
    assert output.is_file()
    assert "warning" in result.stderr.lower()


def test_json_dash_writes_only_json_to_stdout():
    result = invoke(
        "scan",
        str(PROJECT),
        "--offline",
        "--fail-on",
        "none",
        "--json",
        "-",
    )

    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["schema_version"] == "2.0"
    assert payload["findings"]


def test_two_stdout_targets_are_a_usage_error():
    result = invoke(
        "scan",
        str(PROJECT),
        "--offline",
        "--fail-on",
        "none",
        "--json",
        "-",
        "--sarif",
        "-",
    )

    assert result.exit_code == 2


def test_ai_with_offline_is_a_usage_error():
    result = invoke("scan", str(PROJECT), "--offline", "--ai")

    assert result.exit_code == 2


def test_ai_dry_run_is_allowed_with_offline():
    result = invoke(
        "scan",
        str(PROJECT),
        "--offline",
        "--ai-dry-run",
        "--fail-on",
        "none",
        "--json",
        "-",
    )

    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["ai"]["requested"] is True
    assert payload["ai"]["dry_run"] is True
    assert payload["ai"]["status"] in {"skipped", "completed", "failed"}


def test_rules_list_and_explain():
    listed = invoke("rules", "list", "--json")
    explained = invoke("rules", "explain", "vibecheck.secrets.hardcoded", "--json")
    unknown = invoke("rules", "explain", "vibecheck.nope.not-a-rule")

    assert listed.exit_code == 0
    items = json.loads(listed.stdout)
    assert any(item["id"] == "vibecheck.secrets.hardcoded" for item in items)
    assert explained.exit_code == 0
    assert json.loads(explained.stdout)["category"] == "secrets"
    assert unknown.exit_code == 2


def test_rules_list_category_filter():
    result = invoke("rules", "list", "--json", "--category", "secrets")

    assert result.exit_code == 0
    items = json.loads(result.stdout)
    assert items
    assert all(item["category"] == "secrets" for item in items)


def test_verify_requires_exactly_one_baseline_source():
    neither = invoke("verify", str(PROJECT))
    both = invoke("verify", str(PROJECT), "--against", "base.json", "--git-base", "HEAD~1")

    assert neither.exit_code == 2
    assert both.exit_code == 2


def test_help_flags_include_doctor_and_mcp_options():
    doctor_help = invoke("doctor", "--help")
    assert "--json" in doctor_help.stdout
    assert "--config" in doctor_help.stdout
    mcp_help = invoke("mcp", "--help")
    assert mcp_help.exit_code == 0


def test_invalid_ignore_pattern_with_secret_is_redacted(tmp_path):
    token = "AKIA" + "1234567890" + "B3VCAB"
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.py").write_text("x = 1\n", encoding="utf-8")
    (project / ".vibecheckignore").write_text(token + "[\n", encoding="utf-8")

    result = invoke("scan", str(project), "--offline", "--fail-on", "none")

    assert result.exit_code == 2
    assert token not in result.output


def test_invalid_config_key_with_secret_is_redacted(tmp_path):
    token = "AKIA" + "1234567890" + "B3VCAB"
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.py").write_text("x = 1\n", encoding="utf-8")
    config_path = tmp_path / "bad.toml"
    config_path.write_text(
        f'schema_version = 1\n"{token}" = 1\n', encoding="utf-8"
    )

    result = invoke(
        "scan", str(project), "--offline", "--config", str(config_path)
    )

    assert result.exit_code == 2
    assert token not in result.output


def test_verify_threshold_handles_verify_findings():
    from vibecheck.cli import _exit_code_for
    from vibecheck.models import (
        Finding,
        Severity,
        VerifyFinding,
        VerifyReport,
        VerifyStatus,
        VerifySummary,
    )

    finding = Finding(
        tool="vibecheck",
        rule="hardcoded-secret",
        canonical_rule_id="vibecheck.secrets.hardcoded",
        file="app.py",
        line=1,
        severity=Severity.FIX_NOW,
    )
    still_open = VerifyReport(
        findings=(VerifyFinding(finding=finding, status=VerifyStatus.STILL_OPEN),),
        summary=VerifySummary(total=1, still_open=1),
    )
    fixed = VerifyReport(
        findings=(VerifyFinding(finding=finding, status=VerifyStatus.FIXED),),
        summary=VerifySummary(total=1, fixed=1),
    )

    assert _exit_code_for(still_open, Severity.FIX_NOW) == 1
    assert _exit_code_for(fixed, Severity.FIX_NOW) == 0


def _write_scan_project(tmp_path: Path) -> Path:
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.py").write_text(
        'DB_PASSWORD = "a-very-real-looking-password"\n', encoding="utf-8"
    )
    return project


def _html_path_from(output: str) -> Path:
    for line in output.splitlines():
        if line.startswith("HTML report: "):
            return Path(line.split("HTML report: ", 1)[1].strip())
    raise AssertionError(f"no HTML report path in output: {output!r}")


def test_html_flag_writes_report_outside_target_and_prints_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    project = _write_scan_project(tmp_path)
    reports = tmp_path / "reports"
    reports.mkdir()
    monkeypatch.setattr("vibecheck.cli.tempfile.gettempdir", lambda: str(reports))
    monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)

    result = invoke(
        "scan", str(project), "--offline", "--fail-on", "none", "--html"
    )

    assert result.exit_code == 0
    html_path = _html_path_from(result.output)
    assert html_path.is_file()
    assert html_path.parent == reports.resolve()
    assert re.fullmatch(r"vibecheck-project-[0-9a-f]{8,}\.html", html_path.name)
    assert project.resolve() not in html_path.resolve().parents
    document = html_path.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in document
    assert "VibeCheck" in document
    assert [item.name for item in project.iterdir()] == ["app.py"]


def test_open_non_tty_writes_html_without_opening_browser(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    project = _write_scan_project(tmp_path)
    reports = tmp_path / "reports"
    reports.mkdir()
    monkeypatch.setattr("vibecheck.cli.tempfile.gettempdir", lambda: str(reports))
    monkeypatch.setattr("vibecheck.cli._is_interactive_tty", lambda: False)
    opened: list[str] = []
    monkeypatch.setattr(
        "webbrowser.open", lambda url: opened.append(url) or True
    )

    result = invoke(
        "scan", str(project), "--offline", "--fail-on", "none", "--open"
    )

    assert result.exit_code == 0
    html_path = _html_path_from(result.output)
    assert html_path.is_file()
    assert opened == []


def test_open_in_tty_opens_generated_report_in_browser(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    project = _write_scan_project(tmp_path)
    reports = tmp_path / "reports"
    reports.mkdir()
    monkeypatch.setattr("vibecheck.cli.tempfile.gettempdir", lambda: str(reports))
    monkeypatch.setattr("vibecheck.cli._is_interactive_tty", lambda: True)
    opened: list[str] = []
    monkeypatch.setattr(
        "webbrowser.open", lambda url: opened.append(url) or True
    )

    result = invoke(
        "scan", str(project), "--offline", "--fail-on", "none", "--open"
    )

    assert result.exit_code == 0
    html_path = _html_path_from(result.output)
    assert html_path.is_file()
    assert opened == [html_path.resolve().as_uri()]


def test_open_with_out_opens_explicit_report_without_temp_html(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    project = _write_scan_project(tmp_path)
    monkeypatch.setattr("vibecheck.cli._is_interactive_tty", lambda: True)
    opened: list[str] = []
    monkeypatch.setattr(
        "webbrowser.open", lambda url: opened.append(url) or True
    )
    out = tmp_path / "report.html"

    result = invoke(
        "scan",
        str(project),
        "--offline",
        "--fail-on",
        "none",
        "--out",
        str(out),
        "--open",
    )

    assert result.exit_code == 0
    assert out.is_file()
    assert opened == [out.resolve().as_uri()]
    assert "HTML report:" not in result.output


def test_html_and_out_together_is_a_usage_error(tmp_path: Path):
    project = _write_scan_project(tmp_path)
    out = tmp_path / "report.html"

    result = invoke(
        "scan",
        str(project),
        "--offline",
        "--fail-on",
        "none",
        "--out",
        str(out),
        "--html",
    )

    assert result.exit_code == 2
    assert not out.exists()


def test_html_with_json_stdout_keeps_stdout_pure_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    project = _write_scan_project(tmp_path)
    reports = tmp_path / "reports"
    reports.mkdir()
    monkeypatch.setattr("vibecheck.cli.tempfile.gettempdir", lambda: str(reports))

    result = invoke(
        "scan",
        str(project),
        "--offline",
        "--fail-on",
        "none",
        "--json",
        "-",
        "--html",
    )

    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["schema_version"] == "2.0"
    html_path = _html_path_from(result.stderr)
    assert html_path.as_posix() not in result.stdout
    assert html_path.is_file()


def test_ci_environment_disables_interactive_tty(monkeypatch: pytest.MonkeyPatch):
    from vibecheck.cli import _is_interactive_tty

    class FakeStream:
        def isatty(self) -> bool:
            return True

    for name in ("GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "CIRCLECI"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CI", "true")
    assert _is_interactive_tty(FakeStream()) is False

    monkeypatch.delenv("CI")
    assert _is_interactive_tty(FakeStream()) is True


def test_tty_hint_appears_only_without_output_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    project = _write_scan_project(tmp_path)
    reports = tmp_path / "reports"
    reports.mkdir()
    monkeypatch.setattr("vibecheck.cli.tempfile.gettempdir", lambda: str(reports))
    monkeypatch.setattr("vibecheck.cli._is_interactive_tty", lambda: True)

    hinted = invoke("scan", str(project), "--offline", "--fail-on", "none")
    assert hinted.exit_code == 0
    hint_lines = [
        line for line in hinted.stdout.splitlines() if "--html --open" in line
    ]
    assert len(hint_lines) == 1
    assert "--prompt-bundle -" in hint_lines[0]

    json_result = invoke(
        "scan", str(project), "--offline", "--fail-on", "none", "--json", "-"
    )
    assert json_result.exit_code == 0
    assert json.loads(json_result.stdout)["findings"]
    assert "--html --open" not in json_result.stdout
    assert "--prompt-bundle -" not in json_result.output

    out = tmp_path / "report.html"
    out_result = invoke(
        "scan",
        str(project),
        "--offline",
        "--fail-on",
        "none",
        "--out",
        str(out),
    )
    assert out_result.exit_code == 0
    assert "--html --open" not in out_result.output

    html_result = invoke(
        "scan", str(project), "--offline", "--fail-on", "none", "--html"
    )
    assert html_result.exit_code == 0
    assert "--html --open" not in html_result.output


def test_verify_html_writes_temp_report_outside_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import sys
    import types

    from vibecheck.models import VerifyReport, VerifySummary

    project = _write_scan_project(tmp_path)
    baseline = tmp_path / "baseline.json"
    baseline.write_text("[]", encoding="utf-8")
    module = types.ModuleType("vibecheck.verify")
    module.run_verify_command = (
        lambda path, *, against=None, git_base=None, config: VerifyReport(
            summary=VerifySummary()
        )
    )
    monkeypatch.setitem(sys.modules, "vibecheck.verify", module)
    reports = tmp_path / "reports"
    reports.mkdir()
    monkeypatch.setattr("vibecheck.cli.tempfile.gettempdir", lambda: str(reports))

    result = invoke(
        "verify",
        str(project),
        "--against",
        str(baseline),
        "--offline",
        "--fail-on",
        "none",
        "--html",
    )

    assert result.exit_code == 0
    html_path = _html_path_from(result.output)
    assert html_path.is_file()
    assert html_path.parent == reports.resolve()
    assert project.resolve() not in html_path.resolve().parents


def test_non_tty_scan_has_no_html_hint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    project = _write_scan_project(tmp_path)
    monkeypatch.setattr("vibecheck.cli._is_interactive_tty", lambda: False)

    result = invoke("scan", str(project), "--offline", "--fail-on", "none")

    assert result.exit_code == 0
    assert "--html --open" not in result.output
    assert "--prompt-bundle -" not in result.output

