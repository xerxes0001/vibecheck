"""Tests for the terminal report renderer."""

from __future__ import annotations

from pathlib import Path

from vibecheck.models import (
    CheckKind,
    CheckOutcome,
    CheckStatus,
    Confidence,
    Finding,
    ScanResult,
    Severity,
)
from vibecheck.report.terminal import render_terminal

DISCLAIMER_TEXT = (
    "static checks only; cannot prove your app is bug-free or that it works as intended."
)


def make_finding(
    *,
    id: str = "vc-aaaaaaaaaa",
    rule: str = "ruff/F821",
    title: str = "Name used before it is defined",
    severity: Severity = Severity.FIX_NOW,
    confidence: Confidence = Confidence.HIGH,
    file: str = "app.py",
    line: int = 5,
    snippet: str = "print(missing_name)",
    plain_explanation: str = "The code uses a name that was never created.",
    what_could_happen: str = "The app crashes when this line runs.",
    fix_prompt: str = (
        "In app.py near line 5, a name is used before it is defined. "
        "Fix only this issue, do not change other behaviour, then tell me in "
        "simple words what you changed and how I can test it."
    ),
    sources: list[str] | None = None,
    category: str | None = "undefined-name",
) -> Finding:
    return Finding(
        id=id,
        tool=rule.split("/", 1)[0] if "/" in rule else "ruff",
        rule=rule,
        title=title,
        severity=severity,
        confidence=confidence,
        file=file,
        line=line,
        snippet=snippet,
        plain_explanation=plain_explanation,
        what_could_happen=what_could_happen,
        fix_prompt=fix_prompt,
        sources=sources or [rule],
        category=category,
        explanation_source="template",
    )


def make_check(
    *,
    tool: str = "ruff",
    kind: CheckKind = CheckKind.SCANNER,
    status: CheckStatus = CheckStatus.RAN,
    reason_code: str = "",
    reason: str = "",
    findings: list[Finding] | None = None,
    version: str | None = None,
    note: str = "",
) -> CheckOutcome:
    return CheckOutcome(
        tool=tool,
        kind=kind,
        status=status,
        reason_code=reason_code,
        reason=reason,
        findings=findings or [],
        version=version,
        note=note,
    )


def make_result(
    *,
    checks: list[CheckOutcome],
    findings: list[Finding] | None = None,
    modes: dict[str, bool] | None = None,
    warnings: list[str] | None = None,
    scanned_folder: str = "my-app",
) -> ScanResult:
    return ScanResult(
        scanned_folder=scanned_folder,
        modes=modes if modes is not None else {"offline": False, "no_ai": False},
        checks=checks,
        findings=findings or [],
        warnings=warnings or [],
    )


def test_complete_zero_findings_uses_qualified_clean_wording_and_table_labels() -> None:
    checks = [
        make_check(tool="ruff", status=CheckStatus.RAN, version="0.17.8"),
        make_check(
            tool="eslint",
            status=CheckStatus.NOT_APPLICABLE,
            reason_code="no_javascript",
            reason="No JavaScript or TypeScript project files were found.",
        ),
        make_check(tool="own/C1", kind=CheckKind.CHECK, status=CheckStatus.RAN),
    ]
    result = make_result(checks=checks)
    output = render_terminal(result)

    assert output.startswith("VibeCheck 0.1.0 - scan report\n")
    assert "Project: my-app\n" in output
    assert "Mode: Online; explanations: Templates only (local AI not available)" in output

    assert "Ruff" in output and "0.17.8" in output
    assert "ESLint" in output
    assert "VibeCheck C1" in output
    assert "ran" in output
    assert "not needed" in output
    assert "No JavaScript or TypeScript project files were found." in output
    assert "0 issues" in output

    assert "No problems were found by the checks that ran." in output
    assert "checks did not run" not in output
    assert "all clean" not in output.lower()
    assert DISCLAIMER_TEXT in output
    assert "\x1b" not in output


def test_incomplete_report_with_findings_has_grouped_findings_and_not_run_lines() -> None:
    secret = "vibecheck-demo-password-123"
    aws_key = "AKIAVIBETESTFAKE0001"
    fix_now = make_finding(
        id="vc-1111111111",
        title=f'Fix DB_PASSWORD = "{secret}"',
        severity=Severity.FIX_NOW,
        confidence=Confidence.POSSIBLE,
        file="app.py",
        line=12,
        plain_explanation=f"Line reads {aws_key} and is unsafe.",
        what_could_happen="Someone could use this key.",
        fix_prompt=f'In app.py near line 12, DB_PASSWORD = "{secret}" is hardcoded.',
        category="secret",
    )
    fix_soon = make_finding(
        id="vc-2222222222",
        rule="bandit/B110",
        title="Errors are swallowed",
        severity=Severity.FIX_SOON,
        confidence=Confidence.HIGH,
        file="settings.py",
        line=3,
        fix_prompt="In settings.py near line 3, errors are swallowed. Fix only this issue.",
        category="swallowed-error",
    )
    minor = make_finding(
        id="vc-3333333333",
        rule="ruff/F401",
        title="Unused import",
        severity=Severity.MINOR,
        confidence=Confidence.HIGH,
        file="utils.py",
        line=1,
        fix_prompt="In utils.py near line 1, an import is unused. Fix only this issue.",
        category="unused-import",
    )
    checks = [
        make_check(
            tool="ruff",
            status=CheckStatus.RAN,
            version="0.17.8",
            findings=[fix_now, minor],
        ),
        make_check(
            tool="bandit",
            status=CheckStatus.FAILED,
            reason_code="malformed_output",
            reason=f'Bad \x1b[31moutput\x1b[0m with TOKEN="{secret}"\nsecond line',
            findings=[fix_soon],
            version="1.9.4",
            note="partial results kept",
        ),
        make_check(
            tool="semgrep",
            status=CheckStatus.SKIPPED,
            reason_code="not_implemented_yet",
            reason="Semgrep checking is not available in this build yet.",
        ),
        make_check(
            tool="eslint",
            status=CheckStatus.NOT_APPLICABLE,
            reason_code="no_javascript",
            reason="No JavaScript or TypeScript project files were found.",
        ),
    ]
    result = make_result(
        checks=checks,
        findings=[fix_soon, minor, fix_now],
        modes={"offline": True, "no_ai": True},
        warnings=[f"Worried about a secret {aws_key} in a warning"],
    )
    output = render_terminal(result)

    assert "Mode: Offline; explanations: Templates only (local AI disabled)" in output
    assert "Ruff" in output and "Bandit" in output and "Semgrep" in output
    assert "failed" in output
    assert "skipped" in output
    assert "not needed" in output
    assert "1 issue" in output
    assert "2 issues" in output
    assert "partial results kept" in output

    # Sum of skipped and failed only (not not_applicable).
    assert "2 checks did not run — this report does not cover everything." in output
    assert "1 checks did not run" not in output
    assert "No problems were found by the checks that ran." not in output
    assert "all clean" not in output.lower()

    line_fix_now = "[Fix now] Possible — "  # noqa: RUF001 - em dash is intentional
    line_fix_soon = "[Fix soon] Likely — "
    line_minor = "[Minor] Likely — "
    assert line_fix_now in output
    assert line_fix_soon in output
    assert line_minor in output
    assert f"{line_fix_now}Fix DB_PASSWORD" in output
    assert " — app.py:12" in output
    assert " — settings.py:3" in output
    assert " — utils.py:1" in output
    assert output.index(line_fix_now) < output.index(line_fix_soon) < output.index(line_minor)

    assert "    Rule: ruff/F821" in output
    assert "    What's wrong: " in output
    assert "    What could happen: " in output
    assert "    Fix prompt: " in output
    assert "In app.py near line 12" in output

    assert secret not in output
    assert aws_key not in output
    assert "[REDACTED]" in output
    assert "\x1b" not in output
    assert "\nsecond line" not in output
    assert DISCLAIMER_TEXT in output


def test_zero_findings_with_failed_check_is_qualified_and_counts_failed() -> None:
    checks = [
        make_check(
            tool="bandit",
            status=CheckStatus.FAILED,
            reason_code="timeout",
            reason="The tool took too long and was stopped.",
            findings=[],
        ),
        make_check(
            tool="ruff",
            status=CheckStatus.RAN,
            version="0.17.8",
            findings=[],
        ),
    ]
    output = render_terminal(make_result(checks=checks))

    assert "failed" in output
    assert "The tool took too long and was stopped." in output
    assert "No problems were found by the checks that ran." not in output
    assert "1 checks did not run — their areas were not checked." in output
    assert "1 checks did not run — this report does not cover everything." in output
    assert "all clean" not in output.lower()
    assert DISCLAIMER_TEXT in output


def test_skipped_checks_alone_count_as_did_not_run() -> None:
    checks = [
        make_check(
            tool="semgrep",
            status=CheckStatus.SKIPPED,
            reason_code="not_implemented_yet",
            reason="Semgrep checking is not available in this build yet.",
        ),
        make_check(
            tool="gitleaks",
            status=CheckStatus.SKIPPED,
            reason_code="not_implemented_yet",
            reason="Gitleaks checking is not available in this build yet.",
        ),
    ]
    output = render_terminal(make_result(checks=checks))
    assert "2 checks did not run — their areas were not checked." in output
    assert "2 checks did not run — this report does not cover everything." in output
    assert "No problems were found by the checks that ran." not in output


def test_output_paths_are_printed_at_end_when_given() -> None:
    output_dir = Path("/tmp/opencode/report-out")
    json_path = output_dir / "findings.json"
    result = make_result(
        checks=[make_check(tool="ruff", status=CheckStatus.RAN, findings=[])],
    )
    output = render_terminal(result, output_dir=output_dir, json_path=json_path)
    lines = output.rstrip("\n").splitlines()
    assert lines[-2] == f"Output folder: {output_dir}"
    assert lines[-1] == f"JSON report: {json_path}"
    assert output.index(DISCLAIMER_TEXT) < output.index("Output folder:")

    no_paths = render_terminal(result)
    assert "Output folder:" not in no_paths
    assert "JSON report:" not in no_paths


def test_paths_in_findings_are_masked_and_sanitized() -> None:
    finding = make_finding(
        file="sk-ant-1234567890abcdefghijklmnop.py",
        title="Key \x1b[31mleak\x1b[0m\nin title",
        plain_explanation="Contains AKIAVIBETESTFAKE0001",
        what_could_happen="Leaks \u2028 secret",
        fix_prompt='In app.py, DB_PASSWORD = "vibecheck-demo-password-123" is exposed.',
        id="vc-secret0001",
    )
    output = render_terminal(
        make_result(
            checks=[make_check(tool="ruff", findings=[finding])],
            findings=[finding],
        )
    )
    assert "sk-ant-1234567890abcdefghijklmnop" not in output
    assert "AKIAVIBETESTFAKE0001" not in output
    assert "vibecheck-demo-password-123" not in output
    assert "\x1b" not in output
    assert "\u2028" not in output
    assert "\n    Rule:" in output
