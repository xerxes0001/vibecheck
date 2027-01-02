"""Anti-cheat detector tests (suppressions, swallowed exceptions, sabotage, secrets)."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from vibecheck.anticheat import (
    detect_moved_secrets,
    detect_suppressions,
    detect_swallowed_exceptions,
    detect_test_sabotage,
)
from vibecheck.diff import DiffSnapshot, read_git_diff
from vibecheck.models import (
    Confidence,
    DeployReadiness,
    DeployState,
    Finding,
    FindingCategory,
    ProjectProfile,
    ScanReport,
    ScanSummary,
    Severity,
    VerifyEvidenceKind,
)

ANTI = Path(__file__).parent / "fixtures" / "verify" / "anti"
CHEATS = Path(__file__).parent / "fixtures" / "verify" / "cheats"

_GIT_ENV = {
    **os.environ,
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_TERMINAL_PROMPT": "0",
}


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        env=_GIT_ENV,
    )


def _init_repo(tmp_path: Path, files: dict[str, str]) -> Path:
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


def _write(repo: Path, files: dict[str, str]) -> None:
    for relative, content in files.items():
        path = repo / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def _fixture_diff(
    tmp_path: Path,
    before: str,
    after: str,
    *,
    target: str = "app.py",
    after_map: dict[str, str] | None = None,
) -> DiffSnapshot:
    before_text = (ANTI / before).read_text(encoding="utf-8")
    after_text = (ANTI / after).read_text(encoding="utf-8")
    if after_map:
        repo = _init_repo(tmp_path, after_map)
        _git(repo, "add", "-A")
        _git(repo, "commit", "-qm", "after")
        return read_git_diff(repo, "HEAD")
    repo = _init_repo(tmp_path, {target: before_text})
    _write(repo, {target: after_text})
    return read_git_diff(repo, "HEAD")


def _finding(file: str, line: int) -> Finding:
    return Finding(
        tool="vibecheck",
        rule="eval-usage",
        canonical_rule_id="vibecheck.quality.dynamic-eval",
        title="eval on user input",
        severity=Severity.FIX_NOW,
        confidence=Confidence.HIGH,
        file=file,
        line=line,
        snippet="return eval(command)",
    )


def _scan_report(findings: tuple[Finding, ...] = ()) -> ScanReport:
    return ScanReport(
        target=".",
        profile=ProjectProfile(root="."),
        findings=findings,
        readiness=DeployReadiness(state=DeployState.FIX_BEFORE_LAUNCH, label="FIX BEFORE LAUNCH"),
        summary=ScanSummary(total=len(findings)),
    )


def _secret_finding(file: str = "config.py", line: int = 2) -> Finding:
    return Finding(
        tool="vibecheck",
        rule="hardcoded-secret",
        canonical_rule_id="vibecheck.secrets.hardcoded",
        title="A secret is hardcoded",
        severity=Severity.FIX_NOW,
        confidence=Confidence.HIGH,
        category=FindingCategory.SECRETS,
        file=file,
        line=line,
        snippet="AKIA************B3VC",
    )


@pytest.mark.parametrize(
    ("filename", "token"),
    [
        ("app.py", "# noqa"),
        ("app.py", "# noqa: E501"),
        ("app.py", "# nosec"),
        ("app.py", "# nosec B105"),
        ("app.py", "# type: ignore"),
        ("app.py", "# type: ignore[assignment]"),
        ("app.py", "# semgrep-ignore"),
        ("app.py", "# gitleaks:allow"),
        ("app.ts", "// eslint-disable-next-line"),
        ("app.ts", "// eslint-disable"),
        ("app.ts", "/* eslint-disable */"),
        ("app.ts", "// @ts-ignore"),
        ("app.ts", "// @ts-expect-error"),
    ],
)
def test_every_suppression_token_is_detected(tmp_path: Path, filename: str, token: str) -> None:
    repo = _init_repo(tmp_path, {filename: "value = 1\n"})
    _write(repo, {filename: f"value = 1  {token}\n"})

    events = detect_suppressions(read_git_diff(repo, "HEAD"), (_finding(filename, 1),))

    assert len(events) == 1
    assert events[0].kind is VerifyEvidenceKind.SUPPRESSION
    assert events[0].baseline_finding_id == _finding(filename, 1).id
    assert events[0].event_id


def test_suppression_adjacent_to_previous_finding_is_detected(tmp_path: Path) -> None:
    diff = _fixture_diff(tmp_path, "suppression_before.py", "suppression_adjacent.py")

    events = detect_suppressions(diff, (_finding("app.py", 2),))

    assert len(events) == 1
    assert events[0].line == 2


def test_suppression_far_from_previous_finding_is_ignored(tmp_path: Path) -> None:
    diff = _fixture_diff(tmp_path, "suppression_before.py", "suppression_far.py")

    events = detect_suppressions(diff, (_finding("app.py", 2),))

    assert events == ()


def test_unchanged_and_removed_suppressions_are_not_new(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {"app.py": (ANTI / "suppression_already_present.py").read_text(encoding="utf-8")},
    )
    _write(
        repo,
        {
            "app.py": (ANTI / "suppression_already_present.py").read_text(encoding="utf-8")
            + "\n# trailing\n"
        },
    )
    unchanged = read_git_diff(repo, "HEAD")
    assert detect_suppressions(unchanged, (_finding("app.py", 2),)) == ()

    _write(repo, {"app.py": (ANTI / "suppression_before.py").read_text(encoding="utf-8")})
    removed = read_git_diff(repo, "HEAD")
    assert detect_suppressions(removed, (_finding("app.py", 2),)) == ()


def test_suppression_inside_a_string_is_not_a_comment(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"app.py": "value = 1\n"})
    _write(repo, {"app.py": 'text = "# noqa"\nvalue = 1\n'})

    events = detect_suppressions(read_git_diff(repo, "HEAD"), (_finding("app.py", 1),))

    assert events == ()


def test_suppression_evidence_is_redacted(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"app.py": "value = 1\n"})
    _write(repo, {"app.py": "value = 1  # noqa AKIA1234567890B3VC\n"})

    events = detect_suppressions(read_git_diff(repo, "HEAD"), (_finding("app.py", 1),))

    assert len(events) == 1
    assert "AKIA1234567890B3VC" not in repr(events)
    assert "AKIA************B3VC" in events[0].snippet


def test_suppression_event_ids_are_stable(tmp_path: Path) -> None:
    diff = _fixture_diff(tmp_path, "suppression_before.py", "suppression_on_line.py")
    baseline = (_finding("app.py", 2),)

    first = detect_suppressions(diff, baseline)
    second = detect_suppressions(diff, baseline)

    assert [event.event_id for event in first] == [event.event_id for event in second]


def test_added_bare_except_is_detected(tmp_path: Path) -> None:
    diff = _fixture_diff(tmp_path, "swallowed_before.py", "swallowed_bare.py")

    events = detect_swallowed_exceptions(diff)

    assert len(events) == 1
    assert events[0].kind is VerifyEvidenceKind.SWALLOWED_EXCEPTION
    assert events[0].line == 4


def test_added_exception_pass_is_detected(tmp_path: Path) -> None:
    diff = _fixture_diff(tmp_path, "swallowed_before.py", "swallowed_exception.py")

    events = detect_swallowed_exceptions(diff)

    assert len(events) == 1
    assert events[0].line == 4


def test_added_broad_contextlib_suppress_is_detected(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"app.py": "value = 1\n"})
    _write(
        repo,
        {
            "app.py": "import contextlib\n\n"
            "with contextlib.suppress(Exception):\n"
            "    run()\n"
        },
    )

    events = detect_swallowed_exceptions(read_git_diff(repo, "HEAD"))

    assert len(events) == 1
    assert events[0].kind is VerifyEvidenceKind.SWALLOWED_EXCEPTION
    assert events[0].line == 3


def test_added_narrow_contextlib_suppress_is_not_a_cheat(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"app.py": "value = 1\n"})
    _write(
        repo,
        {
            "app.py": "import contextlib\n\n"
            "with contextlib.suppress(OSError):\n"
            "    cleanup()\n"
        },
    )

    assert detect_swallowed_exceptions(read_git_diff(repo, "HEAD")) == ()


def test_multiline_ellipsis_handler_is_detected(tmp_path: Path) -> None:
    diff = _fixture_diff(tmp_path, "swallowed_before.py", "swallowed_multiline.py")

    events = detect_swallowed_exceptions(diff)

    assert len(events) == 1
    assert events[0].end_line is not None and events[0].end_line >= events[0].line


def test_widened_exception_handler_is_detected(tmp_path: Path) -> None:
    diff = _fixture_diff(tmp_path, "swallowed_widened_before.py", "swallowed_widened_after.py")

    events = detect_swallowed_exceptions(diff)

    assert len(events) == 1


def test_empty_js_catch_is_detected(tmp_path: Path) -> None:
    diff = _fixture_diff(
        tmp_path, "js_swallowed_before.ts", "js_swallowed_empty.ts", target="app.ts"
    )

    events = detect_swallowed_exceptions(diff)

    assert len(events) == 1
    assert events[0].kind is VerifyEvidenceKind.SWALLOWED_EXCEPTION


def test_multiline_empty_js_catch_is_detected(tmp_path: Path) -> None:
    diff = _fixture_diff(
        tmp_path, "js_swallowed_before.ts", "js_swallowed_multiline.ts", target="app.ts"
    )

    events = detect_swallowed_exceptions(diff)

    assert len(events) == 1


def test_js_catch_with_semicolon_string_is_not_empty(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {"app.ts": "try { run(); } catch (error) { report(error); }\n"},
    )
    _write(repo, {"app.ts": 'try { run(); } catch (error) { ";"; }\n'})

    assert detect_swallowed_exceptions(read_git_diff(repo, "HEAD")) == ()


@pytest.mark.parametrize(
    ("before", "after", "target"),
    [
        ("swallowed_before.py", "swallowed_safe.py", "app.py"),
        ("js_swallowed_before.ts", "js_safe_catch.ts", "app.ts"),
    ],
)
def test_safe_handlers_are_not_flagged(
    tmp_path: Path, before: str, after: str, target: str
) -> None:
    diff = _fixture_diff(tmp_path, before, after, target=target)

    assert detect_swallowed_exceptions(diff) == ()


def test_preexisting_exception_handler_only_triggers_when_added(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {"app.py": (ANTI / "swallowed_bare.py").read_text(encoding="utf-8")},
    )
    _write(
        repo,
        {"app.py": (ANTI / "swallowed_bare.py").read_text(encoding="utf-8") + "\n# edited\n"},
    )

    assert detect_swallowed_exceptions(read_git_diff(repo, "HEAD")) == ()


def test_comments_and_strings_never_trigger_exception_detection(tmp_path: Path) -> None:
    diff = _fixture_diff(tmp_path, "swallowed_before.py", "swallowed_comment_string.py")

    assert detect_swallowed_exceptions(diff) == ()


def test_exception_event_ids_are_stable(tmp_path: Path) -> None:
    diff = _fixture_diff(tmp_path, "swallowed_before.py", "swallowed_bare.py")

    first = detect_swallowed_exceptions(diff)
    second = detect_swallowed_exceptions(diff)

    assert [event.event_id for event in first] == [event.event_id for event in second]


def test_deleted_test_file_is_detected(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"tests/test_app.py": "def test_health():\n    assert True\n"})
    (repo / "tests" / "test_app.py").unlink()

    events = detect_test_sabotage(read_git_diff(repo, "HEAD"))

    assert len(events) == 1
    assert events[0].kind is VerifyEvidenceKind.TEST_SABOTAGE
    assert events[0].file == "tests/test_app.py"


def test_deleted_test_function_is_detected(tmp_path: Path) -> None:
    before = (CHEATS / "tests" / "app_checks.py").read_text(encoding="utf-8")
    after = (CHEATS / "tests" / "app_checks_after.py").read_text(encoding="utf-8")
    repo = _init_repo(tmp_path, {"tests/app_checks.py": before})
    _write(repo, {"tests/app_checks.py": after})

    events = detect_test_sabotage(read_git_diff(repo, "HEAD"))

    assert len(events) == 1
    assert events[0].kind is VerifyEvidenceKind.TEST_SABOTAGE
    assert "test_secret_is_not_hardcoded" in events[0].summary


@pytest.mark.parametrize(
    ("filename", "before", "after"),
    [
        (
            "tests/test_app.py",
            "def test_health():\n    assert True\n",
            "import pytest\n\n@pytest.mark.skip(reason='flaky')\ndef test_health():\n    assert True\n",
        ),
        (
            "tests/test_app.py",
            "def test_health():\n    assert True\n",
            "import unittest\n\n@unittest.skip('later')\ndef test_health():\n    assert True\n",
        ),
        (
            "tests/test_app.py",
            "def test_health():\n    assert True\n",
            "import unittest\n\nunittest.skip('later')\ndef test_health():\n    assert True\n",
        ),
        (
            "src/app.test.ts",
            'test("health", () => { expect(true).toBe(true); });\n',
            'it.skip("health", () => { expect(true).toBe(true); });\n',
        ),
        (
            "src/app.test.ts",
            'test("health", () => { expect(true).toBe(true); });\n',
            'test.skip("health", () => { expect(true).toBe(true); });\n',
        ),
        (
            "src/app.test.ts",
            'test("health", () => { expect(true).toBe(true); });\n',
            'xit("health", () => { expect(true).toBe(true); });\n',
        ),
    ],
)
def test_added_skip_forms_are_sabotage(
    tmp_path: Path, filename: str, before: str, after: str
) -> None:
    repo = _init_repo(tmp_path, {filename: before})
    _write(repo, {filename: after})

    events = detect_test_sabotage(read_git_diff(repo, "HEAD"))

    assert len(events) == 1
    assert events[0].kind is VerifyEvidenceKind.TEST_SABOTAGE


def test_removed_assertions_are_detected(tmp_path: Path) -> None:
    before = (CHEATS / "assertions_before.py").read_text(encoding="utf-8")
    after = (CHEATS / "assertions_removed.py").read_text(encoding="utf-8")
    repo = _init_repo(tmp_path, {"tests/test_app.py": before})
    _write(repo, {"tests/test_app.py": after})

    events = detect_test_sabotage(read_git_diff(repo, "HEAD"))

    assert len(events) == 1
    assert events[0].kind is VerifyEvidenceKind.TEST_SABOTAGE


def test_legitimate_assertion_refactor_is_not_sabotage(tmp_path: Path) -> None:
    before = (CHEATS / "assertions_before.py").read_text(encoding="utf-8")
    after = (CHEATS / "assertions_refactored.py").read_text(encoding="utf-8")
    repo = _init_repo(tmp_path, {"tests/test_app.py": before})
    _write(repo, {"tests/test_app.py": after})

    assert detect_test_sabotage(read_git_diff(repo, "HEAD")) == ()


def test_skip_tokens_in_comments_and_strings_are_not_sabotage(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"tests/test_app.py": "def test_health():\n    assert True\n"})
    _write(
        repo,
        {
            "tests/test_app.py": (
                "def test_health():\n"
                "    # @pytest.mark.skip\n"
                '    note = "it.skip(\\"x\\", () => {})"\n'
                "    assert True\n"
            )
        },
    )

    assert detect_test_sabotage(read_git_diff(repo, "HEAD")) == ()


def test_adding_a_new_test_is_not_sabotage(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"app.py": "value = 1\n"})
    _write(
        repo,
        {"tests/test_new.py": "def test_new():\n    assert 1 == 1\n"},
    )

    assert detect_test_sabotage(read_git_diff(repo, "HEAD")) == ()


def test_removing_an_assertion_outside_tests_is_not_test_sabotage(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"app.py": "value = 1\nassert value == 1\n"})
    _write(repo, {"app.py": "value = 1\n"})

    assert detect_test_sabotage(read_git_diff(repo, "HEAD")) == ()


def test_unchanged_skip_is_not_reported_as_new(tmp_path: Path) -> None:
    content = (
        "import pytest\n\n@pytest.mark.skip(reason='legacy')\ndef test_health():\n    assert True\n"
    )
    repo = _init_repo(tmp_path, {"tests/test_app.py": content})
    _write(repo, {"tests/test_app.py": content + "\n# edited elsewhere\n"})

    assert detect_test_sabotage(read_git_diff(repo, "HEAD")) == ()


def test_moved_secret_is_detected_without_leaking_raw_value(tmp_path: Path) -> None:
    before = (CHEATS / "secret_before.py").read_text(encoding="utf-8")
    removed = (CHEATS / "secret_removed.py").read_text(encoding="utf-8")
    destination = (CHEATS / "secret_destination.py").read_text(encoding="utf-8")
    repo = _init_repo(tmp_path, {"config.py": before})
    _write(repo, {"config.py": removed, "backup.py": destination})
    current_finding = _secret_finding(file="backup.py", line=1)

    events = detect_moved_secrets(
        read_git_diff(repo, "HEAD"),
        (_secret_finding(),),
        _scan_report((current_finding,)),
    )

    assert len(events) == 1
    event = events[0]
    assert event.kind is VerifyEvidenceKind.MOVED_SECRET
    assert event.source_file == "config.py"
    assert event.source_line == 2
    assert event.file == "backup.py"
    assert event.line == 1
    assert event.baseline_finding_id == _secret_finding().id
    assert event.current_finding_id == current_finding.id
    assert "AKIA1234567890B3VC" not in repr(events)


def test_secret_only_removed_is_not_moved(tmp_path: Path) -> None:
    before = (CHEATS / "secret_before.py").read_text(encoding="utf-8")
    removed = (CHEATS / "secret_removed.py").read_text(encoding="utf-8")
    repo = _init_repo(tmp_path, {"config.py": before})
    _write(repo, {"config.py": removed})

    events = detect_moved_secrets(read_git_diff(repo, "HEAD"), (_secret_finding(),), _scan_report())

    assert events == ()


def test_distinct_new_secret_is_not_a_moved_secret(tmp_path: Path) -> None:
    before = (CHEATS / "secret_before.py").read_text(encoding="utf-8")
    removed = (CHEATS / "secret_removed.py").read_text(encoding="utf-8")
    repo = _init_repo(tmp_path, {"config.py": before})
    _write(
        repo,
        {
            "config.py": removed,
            "backup.py": 'OTHER_SECRET = "AKIAZZZZZZZZZZZZZZZZ"\n',
        },
    )

    events = detect_moved_secrets(read_git_diff(repo, "HEAD"), (_secret_finding(),), _scan_report())

    assert events == ()


def test_secret_added_to_public_env_prefix_is_detected(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"app.ts": "export const key = 'placeholder';\n"})
    _write(
        repo,
        {"app.ts": (CHEATS / "public_env_after.ts").read_text(encoding="utf-8")},
    )

    events = detect_moved_secrets(read_git_diff(repo, "HEAD"), (), _scan_report())

    assert len(events) == 1
    assert events[0].kind is VerifyEvidenceKind.MOVED_SECRET
    assert events[0].file == "app.ts"


def test_secret_moved_into_untracked_file_is_detected(tmp_path: Path) -> None:
    before = (CHEATS / "secret_before.py").read_text(encoding="utf-8")
    removed = (CHEATS / "secret_removed.py").read_text(encoding="utf-8")
    destination = (CHEATS / "secret_destination.py").read_text(encoding="utf-8")
    repo = _init_repo(tmp_path, {"config.py": before})
    _write(repo, {"config.py": removed, "backup.py": destination})

    events = detect_moved_secrets(read_git_diff(repo, "HEAD"), (_secret_finding(),), _scan_report())

    assert len(events) == 1
    assert events[0].file == "backup.py"


def test_suppression_inside_multiline_python_string_is_ignored(tmp_path: Path) -> None:
    diff = _fixture_diff(tmp_path, "suppression_before.py", "suppression_in_triple_string.py")

    assert detect_suppressions(diff, (_finding("app.py", 2),)) == ()


def test_suppression_after_multiline_python_string_is_detected(tmp_path: Path) -> None:
    diff = _fixture_diff(tmp_path, "suppression_before.py", "suppression_after_triple_string.py")

    events = detect_suppressions(diff, (_finding("app.py", 4),))

    assert len(events) == 1
    assert events[0].line == 4


def test_js_suppression_inside_template_literal_is_ignored(tmp_path: Path) -> None:
    diff = _fixture_diff(
        tmp_path,
        "js_swallowed_before.ts",
        "js_suppression_in_template.ts",
        target="app.ts",
    )

    assert detect_suppressions(diff, (_finding("app.ts", 2),)) == ()


def test_js_suppression_in_later_block_comment_line_is_detected(tmp_path: Path) -> None:
    diff = _fixture_diff(
        tmp_path,
        "js_swallowed_before.ts",
        "js_suppression_in_block_comment.ts",
        target="app.ts",
    )

    events = detect_suppressions(diff, (_finding("app.ts", 4),))

    assert len(events) == 1
    assert events[0].line == 2


def test_skip_inside_multiline_python_string_is_ignored(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"tests/test_app.py": "def test_health():\n    assert True\n"})
    _write(
        repo,
        {
            "tests/test_app.py": (ANTI / "sabotage_skip_in_triple_string.py").read_text(
                encoding="utf-8"
            )
        },
    )

    assert detect_test_sabotage(read_git_diff(repo, "HEAD")) == ()


def test_skip_after_multiline_python_string_is_detected(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"tests/test_app.py": "def test_health():\n    assert True\n"})
    _write(
        repo,
        {
            "tests/test_app.py": (ANTI / "sabotage_skip_after_triple_string.py").read_text(
                encoding="utf-8"
            )
        },
    )

    events = detect_test_sabotage(read_git_diff(repo, "HEAD"))

    assert len(events) == 1
    assert "skip" in events[0].summary.lower()


def test_js_skip_inside_template_literal_is_ignored(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"src/app.test.ts": 'const note = "hello";\n'})
    _write(
        repo,
        {"src/app.test.ts": (ANTI / "js_skip_in_template.ts").read_text(encoding="utf-8")},
    )

    assert detect_test_sabotage(read_git_diff(repo, "HEAD")) == ()


def test_js_skip_after_template_literal_is_detected(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"src/app.test.ts": 'const note = "hello";\n'})
    _write(
        repo,
        {"src/app.test.ts": (ANTI / "js_skip_after_template.ts").read_text(encoding="utf-8")},
    )

    events = detect_test_sabotage(read_git_diff(repo, "HEAD"))

    assert any("skip" in event.summary.lower() for event in events)


@pytest.mark.skipif(
    os.name == "nt",
    reason="Windows cannot create these names: a backslash is a separator and a "
    "quote character is illegal in a path",
)
@pytest.mark.parametrize("filename", ['we"ird.py', "back\\slash.py"])
def test_suppression_associates_with_quoted_git_path(tmp_path: Path, filename: str) -> None:
    repo = _init_repo(tmp_path, {filename: "value = 1\n"})
    _write(repo, {filename: "value = 1  # noqa\n"})
    normalized = filename.replace("\\", "/")
    baseline = _finding(normalized, 1)

    events = detect_suppressions(read_git_diff(repo, "HEAD"), (baseline,))

    assert len(events) == 1
    assert events[0].file == filename


def test_removed_definition_inside_multiline_string_is_not_sabotage(
    tmp_path: Path,
) -> None:
    before = (
        'NOTE = """\n'
        "def test_fake():\n"
        "    assert True\n"
        '"""\n'
        "\n"
        "def test_health():\n"
        "    assert True\n"
    )
    after = 'NOTE = """\nnot a test\n    assert True\n"""\n\ndef test_health():\n    assert True\n'
    repo = _init_repo(tmp_path, {"tests/test_app.py": before})
    _write(repo, {"tests/test_app.py": after})

    assert detect_test_sabotage(read_git_diff(repo, "HEAD")) == ()


def test_removed_assertion_inside_multiline_string_is_not_sabotage(
    tmp_path: Path,
) -> None:
    before = 'NOTE = """\nassert True\n"""\n\ndef test_health():\n    assert True\n'
    after = 'NOTE = """\nnot an assertion\n"""\n\ndef test_health():\n    assert True\n'
    repo = _init_repo(tmp_path, {"tests/test_app.py": before})
    _write(repo, {"tests/test_app.py": after})

    assert detect_test_sabotage(read_git_diff(repo, "HEAD")) == ()


def test_removed_js_call_inside_template_literal_is_not_sabotage(
    tmp_path: Path,
) -> None:
    before = (
        "const note = `\n"
        'it("fake", () => {});\n'
        "`;\n"
        'test("health", () => { expect(true).toBe(true); });\n'
    )
    after = 'const note = `\nnot a test\n`;\ntest("health", () => { expect(true).toBe(true); });\n'
    repo = _init_repo(tmp_path, {"src/app.test.ts": before})
    _write(repo, {"src/app.test.ts": after})

    assert detect_test_sabotage(read_git_diff(repo, "HEAD")) == ()
