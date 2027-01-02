"""Tests for the ``vibecheck brief`` CLI command."""

from __future__ import annotations

import json
import sys
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

from click.testing import CliRunner

sys.path.insert(0, str(Path(__file__).parent / "fixtures" / "v22_brief_html"))

from html_builders import (
    FixtureAIBriefStatus,
    sample_brief,
)

from vibecheck import cli_brief
from vibecheck.cli import main
from vibecheck.models import AIState, model_to_dict


def _fake_inputs() -> SimpleNamespace:
    return SimpleNamespace(
        graph=SimpleNamespace(),
        scan_report=SimpleNamespace(),
        lens_run=None,
        files=SimpleNamespace(),
    )


def _install_mocks(monkeypatch, *, report=None) -> dict[str, object]:
    calls: dict[str, object] = {}
    chosen = report if report is not None else sample_brief()

    def collect(path, *, config, lens_selection):
        calls["collect"] = (path, config, lens_selection)
        return _fake_inputs()

    def build(inputs, *, mode, max_questions):
        calls["build"] = (mode, max_questions)
        return chosen

    def enrich(report_obj, **kwargs):
        calls["enrich"] = kwargs
        return chosen

    def serialize(report_obj):
        return json.dumps(
            model_to_dict(report_obj),
            separators=(",", ":"),
            ensure_ascii=False,
        )

    def markdown(report_obj):
        return "# VibeCheck Brief\n\nbody\n"

    def html(report_obj):
        return "<!DOCTYPE html><html><body>deck</body></html>\n"

    monkeypatch.setattr(cli_brief, "_collect_inputs", collect)
    monkeypatch.setattr(cli_brief, "_build_report", build)
    monkeypatch.setattr(cli_brief, "_enrich_report", enrich)
    monkeypatch.setattr(cli_brief, "_serialize_report", serialize)
    monkeypatch.setattr(cli_brief, "_render_markdown", markdown)
    monkeypatch.setattr(cli_brief, "_render_html", html)
    return calls


def _target(tmp_path: Path) -> Path:
    target = tmp_path / "repo"
    target.mkdir(exist_ok=True)
    (target / "app.py").write_text("print('ok')\n", encoding="utf-8")
    return target


def test_brief_help_exposes_exact_defaults_and_choices() -> None:
    result = CliRunner(mix_stderr=False).invoke(main, ["brief", "--help"])

    assert result.exit_code == 0
    for flag in (
        "--mode",
        "--out",
        "--html",
        "--open",
        "--markdown",
        "--json",
        "--lens",
        "--max-questions",
        "--ai",
        "--ai-dry-run",
        "--ai-max-files",
        "--interactive",
        "--offline",
        "--config",
        "--no-cache",
    ):
        assert flag in result.output
    assert "overview|interview|review" in result.output
    assert "1-30" in result.output
    assert "[default: 12]" in result.output
    assert "[default: 8]" in result.output


def test_brief_json_stdout_is_pure_and_valid(tmp_path: Path, monkeypatch) -> None:
    _install_mocks(monkeypatch)
    result = CliRunner(mix_stderr=False).invoke(
        main,
        ["brief", str(_target(tmp_path)), "--offline", "--json", "-"],
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["schema_version"] == "2.2"
    assert payload["mode"] == "interview"
    assert "Brief:" in result.stderr
    assert "Brief:" not in result.stdout


def test_brief_rejects_bad_flag_combinations(tmp_path: Path, monkeypatch) -> None:
    _install_mocks(monkeypatch)
    target = str(_target(tmp_path))
    for args in (
        ["--offline", "--ai"],
        ["--json", "-", "--markdown", "-"],
        ["--out", str(tmp_path / "x.html"), "--html"],
        ["--out", "-"],
        ["--max-questions", "0"],
        ["--max-questions", "31"],
        ["--ai-max-files", "0"],
        ["--ai-max-files", "31"],
    ):
        result = CliRunner(mix_stderr=False).invoke(main, ["brief", target, *args])
        assert result.exit_code == 2, args


def test_brief_interactive_requires_tty_and_exclusive_stdout(
    tmp_path: Path, monkeypatch
) -> None:
    _install_mocks(monkeypatch)
    target = str(_target(tmp_path))

    result = CliRunner(mix_stderr=False).invoke(main, ["brief", target, "--offline", "--interactive"])
    assert result.exit_code == 2

    monkeypatch.setattr("vibecheck.cli._is_interactive_tty", lambda: True)
    result = CliRunner(mix_stderr=False).invoke(
        main,
        ["brief", target, "--offline", "--interactive", "--json", "-"],
    )
    assert result.exit_code == 2


def test_brief_rejects_interactive_ai_dry_run_before_coaching(
    tmp_path: Path, monkeypatch
) -> None:
    _install_mocks(monkeypatch)
    monkeypatch.setattr("vibecheck.cli._is_interactive_tty", lambda: True)
    calls: list[object] = []

    def fake_coach(*args, **kwargs):
        calls.append((args, kwargs))
        return ("Nailed it.", "Missed it.", "Sharpen it.")

    monkeypatch.setattr("vibecheck.brief.ai_coach.coach_answer", fake_coach)
    result = CliRunner(mix_stderr=False).invoke(
        main,
        [
            "brief",
            str(_target(tmp_path)),
            "--offline",
            "--ai",
            "--ai-dry-run",
            "--interactive",
        ],
        input="my answer\ng\n",
    )

    assert result.exit_code == 2
    assert calls == []


def test_brief_html_writes_temp_outside_target_and_no_target_writes(
    tmp_path: Path, monkeypatch
) -> None:
    _install_mocks(monkeypatch)
    target = _target(tmp_path)
    before = {path.name: path.read_bytes() for path in target.iterdir()}
    temp_out = tmp_path / "temp-brief.html"
    monkeypatch.setattr("vibecheck.cli._temp_html_path", lambda path: temp_out)

    result = CliRunner(mix_stderr=False).invoke(main, ["brief", str(target), "--offline", "--html"])

    assert result.exit_code == 0, result.output
    assert temp_out.is_file()
    assert "deck" in temp_out.read_text(encoding="utf-8")
    assert f"HTML brief: {temp_out}" in result.output
    assert {path.name: path.read_bytes() for path in target.iterdir()} == before


def test_brief_open_non_tty_is_noop(tmp_path: Path, monkeypatch) -> None:
    _install_mocks(monkeypatch)
    target = _target(tmp_path)
    temp_out = tmp_path / "temp-brief.html"
    monkeypatch.setattr("vibecheck.cli._temp_html_path", lambda path: temp_out)

    def fail_open(*args, **kwargs):
        raise AssertionError("browser should not open in non-TTY mode")

    monkeypatch.setattr("webbrowser.open", fail_open)
    result = CliRunner(mix_stderr=False).invoke(
        main, ["brief", str(target), "--offline", "--open"]
    )
    assert result.exit_code == 0, result.output
    assert temp_out.is_file()


def test_brief_temp_html_uses_brief_filename_outside_target(
    tmp_path: Path, monkeypatch
) -> None:
    _install_mocks(monkeypatch)
    target = _target(tmp_path)
    shared = tmp_path / "vibecheck-repo-abcdef123456.html"
    monkeypatch.setattr("vibecheck.cli._temp_html_path", lambda path: shared)

    result = CliRunner(mix_stderr=False).invoke(main, ["brief", str(target), "--offline", "--html"])

    assert result.exit_code == 0, result.output
    expected = tmp_path / "vibecheck-brief-repo-abcdef123456.html"
    assert expected.is_file()
    assert f"HTML brief: {expected}" in result.output


def test_brief_no_flags_prints_summary_and_tty_hint(tmp_path: Path, monkeypatch) -> None:
    _install_mocks(monkeypatch)
    result = CliRunner(mix_stderr=False).invoke(
        main, ["brief", str(_target(tmp_path)), "--offline"]
    )
    assert result.exit_code == 0
    assert "Brief: messy-app (interview) · 1 flows · 2 reading steps · 1 questions" in result.output
    assert "AI: completed" in result.output
    assert "Tip:" not in result.output

    monkeypatch.setattr("vibecheck.cli._is_interactive_tty", lambda: True)
    hinted = CliRunner(mix_stderr=False).invoke(
        main, ["brief", str(_target(tmp_path)), "--offline"]
    )
    assert hinted.exit_code == 0
    assert "Tip: add --html --open for the study deck, or --interactive to drill." in hinted.output


def test_brief_ai_dry_run_and_ai_failure_exit_zero(tmp_path: Path, monkeypatch) -> None:
    calls = _install_mocks(monkeypatch)
    target = str(_target(tmp_path))

    result = CliRunner(mix_stderr=False).invoke(
        main, ["brief", target, "--offline", "--json", "-", "--ai-dry-run"]
    )
    assert result.exit_code == 0, result.output
    assert calls["enrich"]["dry_run"] is True
    assert calls["enrich"]["max_files"] == 8

    failed = replace(
        sample_brief(),
        ai_status=FixtureAIBriefStatus(requested=True, state="failed", reason="provider down"),
    )
    _install_mocks(monkeypatch, report=failed)
    result = CliRunner(mix_stderr=False).invoke(
        main, ["brief", target, "--json", "-", "--ai"]
    )
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["ai_status"]["state"] == "failed"
    assert "AI: failed" in result.stderr


def test_brief_ai_dry_run_does_not_construct_client_or_require_key(
    tmp_path: Path, monkeypatch
) -> None:
    calls = _install_mocks(monkeypatch)
    monkeypatch.delenv("VIBECHECK_AI_API_KEY", raising=False)
    result = CliRunner(mix_stderr=False).invoke(
        main,
        ["brief", str(_target(tmp_path)), "--offline", "--ai-dry-run", "--json", "-"],
    )
    assert result.exit_code == 0, result.output
    assert "enrich" in calls


def test_brief_ai_dry_run_renders_packet_in_human_mode(
    tmp_path: Path, monkeypatch
) -> None:
    def fail_client(*args, **kwargs):
        raise AssertionError("dry run constructed an AI client")

    monkeypatch.setattr(
        "vibecheck.ai.client.OpenAICompatibleClient",
        fail_client,
    )
    result = CliRunner(mix_stderr=False).invoke(
        main,
        ["brief", str(_target(tmp_path)), "--offline", "--ai-dry-run"],
    )

    assert result.exit_code == 0, result.output
    assert "AI dry run:" in result.output
    assert "0 network calls" in result.output
    assert '"allowed_files"' in result.output


def test_brief_mode_and_output_files(tmp_path: Path, monkeypatch) -> None:
    calls = _install_mocks(monkeypatch)
    target = _target(tmp_path)
    json_out = tmp_path / "brief.json"
    md_out = tmp_path / "brief.md"
    html_out = tmp_path / "brief.html"

    result = CliRunner(mix_stderr=False).invoke(
        main,
        [
            "brief",
            str(target),
            "--offline",
            "--mode",
            "review",
            "--max-questions",
            "15",
            "--json",
            str(json_out),
            "--markdown",
            str(md_out),
            "--out",
            str(html_out),
        ],
    )

    assert result.exit_code == 0, result.output
    assert calls["build"] == ("review", 15)
    assert json_out.read_text(encoding="utf-8").startswith("{")
    assert md_out.read_text(encoding="utf-8").startswith("# VibeCheck Brief")
    assert "deck" in html_out.read_text(encoding="utf-8")


def test_brief_missing_target_returns_two(tmp_path: Path, monkeypatch) -> None:
    _install_mocks(monkeypatch)
    result = CliRunner(mix_stderr=False).invoke(main, ["brief", str(tmp_path / "missing"), "--offline"])
    assert result.exit_code == 2


def test_brief_enrich_boundary_preserves_runtime_provider_failure(
    monkeypatch,
) -> None:
    report = sample_brief()

    def fail_enrich(*args, **kwargs):
        raise RuntimeError("provider unavailable")

    monkeypatch.setattr(
        "vibecheck.brief.ai_coach.enrich_brief_with_ai",
        fail_enrich,
    )
    result = cli_brief._enrich_report(
        report,
        inputs=_fake_inputs(),
        config=SimpleNamespace(),
        mode="overview",
        max_questions=10,
        max_files=8,
        dry_run=False,
    )

    assert result.ai_status.state is AIState.FAILED
    assert "provider unavailable" in result.ai_status.reason
