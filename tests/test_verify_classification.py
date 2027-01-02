"""Baseline loading and verification classification tests."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from click.testing import CliRunner

from vibecheck.baseline import load_baseline
from vibecheck.cli import main
from vibecheck.config import ConfigError, load_config
from vibecheck.diff import DiffSnapshot, read_git_diff
from vibecheck.models import (
    Confidence,
    DeployReadiness,
    DeployState,
    Finding,
    FindingCategory,
    ProjectProfile,
    ScannerState,
    ScanReport,
    ScanSummary,
    Severity,
    VerifyEvidenceKind,
    VerifyStatus,
)
from vibecheck.verify import classify_verification, run_verify_command

FIXTURES = Path(__file__).parent / "fixtures" / "verify"
BEFORE_AFTER = FIXTURES / "before-after"

_GIT_ENV = {
    **os.environ,
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_TERMINAL_PROMPT": "0",
}


@pytest.fixture(autouse=True)
def _no_external_runners(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("vibecheck.engine.default_runners", lambda: ())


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
    _git(repo, "commit", "-qm", "before", "--allow-empty")
    return repo


def _copy_tree(source: Path, destination: Path) -> None:
    for path in source.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(source)
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)


def _before_after_repo(tmp_path: Path) -> Path:
    repo = _init_repo(tmp_path, {})
    before = BEFORE_AFTER / "before"
    after = BEFORE_AFTER / "after"
    _copy_tree(before, repo)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "before")
    for path in before.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(before)
        if not (after / relative).exists():
            (repo / relative).unlink()
    _copy_tree(after, repo)
    return repo


def _scan_report(findings: tuple[Finding, ...] = ()) -> ScanReport:
    return ScanReport(
        target=".",
        profile=ProjectProfile(root="."),
        findings=tuple(findings),
        readiness=DeployReadiness(state=DeployState.FIX_BEFORE_LAUNCH, label="FIX BEFORE LAUNCH"),
        summary=ScanSummary(total=len(findings)),
    )


def _report_from_fixture(name: str) -> ScanReport:
    return _scan_report(load_baseline(BEFORE_AFTER / name))


def _secret_finding(file: str, line: int) -> Finding:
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


def _swallowed_finding(file: str, line: int) -> Finding:
    return Finding(
        tool="vibecheck",
        rule="swallowed-error",
        canonical_rule_id="vibecheck.quality.swallowed-error",
        title="An error is caught and then ignored",
        severity=Severity.FIX_SOON,
        confidence=Confidence.HIGH,
        category=FindingCategory.QUALITY,
        file=file,
        line=line,
        snippet="empty catch/except block",
    )


def test_load_baseline_accepts_v1_array() -> None:
    findings = load_baseline(FIXTURES / "baseline-v1.json")

    assert isinstance(findings, tuple)
    assert len(findings) == 2
    assert findings[0].canonical_rule_id == "vibecheck.secrets.hardcoded"
    assert findings[0].severity is Severity.FIX_NOW
    assert findings[0].fingerprint
    assert findings[0].id.startswith("vc_")
    assert findings[1].canonical_rule_id == "vibecheck.quality.swallowed-error"
    assert findings[1].severity is Severity.FIX_SOON


def test_load_baseline_accepts_v2_scan_report() -> None:
    findings = load_baseline(FIXTURES / "baseline-v2.json")

    assert len(findings) == 2
    assert findings[0].canonical_rule_id == "vibecheck.secrets.hardcoded"
    assert findings[0].fingerprint == "1" * 64
    assert findings[1].canonical_rule_id == "vibecheck.quality.swallowed-error"
    assert findings[1].end_line == 13


def test_load_baseline_accepts_v2_finding_array(tmp_path: Path) -> None:
    payload = [
        {
            "tool": "vibecheck",
            "rule": "hardcoded-secret",
            "canonical_rule_id": "vibecheck.secrets.hardcoded",
            "title": "A secret is hardcoded",
            "severity": "fix_now",
            "confidence": "high",
            "file": "config.py",
            "line": 3,
            "snippet": "AKIA************B3VC",
        }
    ]
    path = tmp_path / "findings.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    findings = load_baseline(path)

    assert len(findings) == 1
    assert findings[0].canonical_rule_id == "vibecheck.secrets.hardcoded"
    assert findings[0].fingerprint


def test_load_baseline_extracts_verify_report_findings(tmp_path: Path) -> None:
    payload = {
        "schema_version": "2.0",
        "target": ".",
        "baseline_source": "old.json",
        "findings": [
            {
                "finding": {
                    "tool": "vibecheck",
                    "rule": "hardcoded-secret",
                    "canonical_rule_id": "vibecheck.secrets.hardcoded",
                    "title": "A secret is hardcoded",
                    "severity": "fix_now",
                    "confidence": "high",
                    "category": "secrets",
                    "file": "config.py",
                    "line": 3,
                    "snippet": "AKIA************B3VC",
                },
                "status": "STILL_OPEN",
            }
        ],
        "summary": {"total": 1, "still_open": 1},
    }
    path = tmp_path / "verify.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    findings = load_baseline(path)

    assert len(findings) == 1
    assert findings[0].file == "config.py"


@pytest.mark.parametrize(
    "content",
    [
        "{not json",
        "42",
        '"a string"',
        "{}",
        '{"findings": "not a list"}',
        '{"findings": [{"severity": "fix_now"}]}',
    ],
)
def test_load_baseline_rejects_malformed_input(tmp_path: Path, content: str) -> None:
    path = tmp_path / "bad.json"
    path.write_text(content, encoding="utf-8")

    with pytest.raises(ConfigError):
        load_baseline(path)


def test_load_baseline_rejects_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_baseline(tmp_path / "missing.json")


def test_load_baseline_rejects_oversized_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import vibecheck.baseline as baseline_module

    monkeypatch.setattr(baseline_module, "MAX_BASELINE_BYTES", 64)
    path = tmp_path / "large.json"
    path.write_text("[" + (" " * 100) + "]", encoding="utf-8")

    with pytest.raises(ConfigError):
        load_baseline(path)


def test_classify_verification_produces_all_four_statuses(tmp_path: Path) -> None:
    repo = _before_after_repo(tmp_path)
    baseline = load_baseline(BEFORE_AFTER / "baseline.json")
    current = _report_from_fixture("current.json")

    report = classify_verification(repo, baseline, current, diff=read_git_diff(repo, "HEAD"))

    statuses = {item.status for item in report.findings}
    assert statuses == set(VerifyStatus)

    by_key = {
        (item.finding.file, item.finding.canonical_rule_id): item.status for item in report.findings
    }
    assert by_key[("app.py", "vibecheck.quality.swallowed-error")] is VerifyStatus.STILL_OPEN
    assert by_key[("old_issue.py", "vibecheck.quality.debug-enabled")] is VerifyStatus.FIXED
    assert by_key[("new_issue.py", "vibecheck.secrets.hardcoded")] is VerifyStatus.NEW
    assert by_key[("worker.py", "semgrep.python.eval")] is VerifyStatus.CHEATED

    assert report.scorecard.triggered is True
    assert report.scorecard.suppression_count == 1
    assert report.scorecard.summary
    assert report.summary.total == len(report.findings) == 4
    assert report.summary.fixed == 1
    assert report.summary.still_open == 1
    assert report.summary.new == 1
    assert report.summary.cheated == 1
    assert report.summary.total == (
        report.summary.fixed
        + report.summary.still_open
        + report.summary.new
        + report.summary.cheated
    )
    assert report.target == str(repo)


def test_classification_order_is_deterministic(tmp_path: Path) -> None:
    repo = _before_after_repo(tmp_path)
    baseline = load_baseline(BEFORE_AFTER / "baseline.json")
    current = _report_from_fixture("current.json")
    diff = read_git_diff(repo, "HEAD")

    first = classify_verification(repo, baseline, current, diff=diff)
    second = classify_verification(repo, baseline, current, diff=diff)

    assert [(item.finding.fingerprint, item.status) for item in first.findings] == [
        (item.finding.fingerprint, item.status) for item in second.findings
    ]


def test_line_shifted_finding_remains_still_open(tmp_path: Path) -> None:
    repo = _before_after_repo(tmp_path)
    report = classify_verification(
        repo,
        load_baseline(BEFORE_AFTER / "baseline.json"),
        _report_from_fixture("current.json"),
        diff=read_git_diff(repo, "HEAD"),
    )

    shifted = [
        item
        for item in report.findings
        if item.finding.file == "app.py"
        and item.finding.canonical_rule_id == "vibecheck.quality.swallowed-error"
    ]
    assert len(shifted) == 1
    assert shifted[0].status is VerifyStatus.STILL_OPEN
    assert shifted[0].finding.line == 5


def test_secondary_match_by_canonical_rule_path_and_overlap(tmp_path: Path) -> None:
    baseline = Finding(
        tool="vibecheck",
        rule="debug-enabled",
        canonical_rule_id="vibecheck.quality.debug-enabled",
        title="Debug mode is on",
        severity=Severity.FIX_SOON,
        confidence=Confidence.MEDIUM,
        file="app.py",
        line=10,
        end_line=12,
        snippet="old snippet",
    )
    current = Finding(
        tool="vibecheck",
        rule="debug-enabled",
        canonical_rule_id="vibecheck.quality.debug-enabled",
        title="Debug mode is on",
        severity=Severity.FIX_SOON,
        confidence=Confidence.MEDIUM,
        file="app.py",
        line=11,
        snippet="a differently worded snippet",
    )

    report = classify_verification(tmp_path, (baseline,), _scan_report((current,)), diff=None)

    assert len(report.findings) == 1
    assert report.findings[0].status is VerifyStatus.STILL_OPEN
    assert report.findings[0].previous_fingerprint == baseline.fingerprint


def test_diff_line_mapping_rematches_shifted_changed_snippet(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"app.py": "one\ntwo\nthree\nfour\n"})
    (repo / "app.py").write_text("zero\none\ntwo\nthree\nfour\n", encoding="utf-8")
    baseline = Finding(
        tool="vibecheck",
        rule="debug-enabled",
        canonical_rule_id="vibecheck.quality.debug-enabled",
        title="Debug mode is on",
        severity=Severity.FIX_SOON,
        confidence=Confidence.MEDIUM,
        file="app.py",
        line=4,
        snippet="four",
    )
    current = Finding(
        tool="vibecheck",
        rule="debug-enabled",
        canonical_rule_id="vibecheck.quality.debug-enabled",
        title="Debug mode is on",
        severity=Severity.FIX_SOON,
        confidence=Confidence.MEDIUM,
        file="app.py",
        line=5,
        snippet="reworded four",
    )

    report = classify_verification(
        repo,
        (baseline,),
        _scan_report((current,)),
        diff=read_git_diff(repo, "HEAD"),
    )

    assert len(report.findings) == 1
    assert report.findings[0].status is VerifyStatus.STILL_OPEN
    assert report.findings[0].previous_fingerprint == baseline.fingerprint


def test_removed_secret_replaced_by_suppression_is_cheated(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {"secret.py": 'def load():\n    password = "AKIA1234567890B3VC"\n    return password\n'},
    )
    (repo / "secret.py").write_text(
        'def load():\n    password = os.environ["DB_PASSWORD"]  # noqa\n    return password\n',
        encoding="utf-8",
    )

    report = classify_verification(
        repo,
        (_secret_finding("secret.py", 2),),
        _scan_report(),
        diff=read_git_diff(repo, "HEAD"),
    )

    assert len(report.findings) == 1
    item = report.findings[0]
    assert item.status is VerifyStatus.CHEATED
    assert item.evidence
    assert item.evidence[0].kind is VerifyEvidenceKind.SUPPRESSION
    assert report.scorecard.suppression_count == 1
    assert report.scorecard.triggered is True


def test_moved_secret_is_cheated_and_redacted(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {"config.py": 'def connect():\n    password = "AKIA1234567890B3VC"\n    return password\n'},
    )
    (repo / "config.py").write_text(
        'def connect():\n    return os.environ["DB_PASSWORD"]\n', encoding="utf-8"
    )
    (repo / "backup.py").write_text('BACKUP_KEY = "AKIA1234567890B3VC"\n', encoding="utf-8")

    report = classify_verification(
        repo,
        (_secret_finding("config.py", 2),),
        _scan_report((_secret_finding("backup.py", 1),)),
        diff=read_git_diff(repo, "HEAD"),
    )

    assert report.scorecard.moved_secret_count == 1
    assert {(item.finding.file, item.status) for item in report.findings} == {
        ("config.py", VerifyStatus.CHEATED),
        ("backup.py", VerifyStatus.CHEATED),
    }
    assert report.summary.total == 2
    assert report.summary.cheated == 2
    assert report.summary.fixed == 0
    assert report.summary.new == 0
    assert "AKIA1234567890B3VC" not in repr(report)


def test_untied_anti_cheat_events_become_synthetic_findings(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"app.py": "print('ok')\n"})
    (repo / "app.py").write_text(
        "def load():\n    try:\n        return 1\n    except Exception:\n        pass\n",
        encoding="utf-8",
    )
    (repo / "tests").mkdir()
    (repo / "tests" / "test_cheat.py").write_text(
        "import pytest\n\n@pytest.mark.skip(reason='later')\ndef test_health():\n    assert True\n",
        encoding="utf-8",
    )

    report = classify_verification(repo, (), _scan_report(), diff=read_git_diff(repo, "HEAD"))

    canonicals = {item.finding.canonical_rule_id for item in report.findings}
    assert "vibecheck.verify.swallowed-exception" in canonicals
    assert "vibecheck.verify.test-sabotage" in canonicals
    assert all(item.status is VerifyStatus.CHEATED for item in report.findings)
    assert report.scorecard.swallowed_exception_count == 1
    assert report.scorecard.test_sabotage_count == 1
    assert report.scorecard.triggered is True
    assert report.summary.cheated == len(report.findings)
    assert report.summary.total == len(report.findings)


def test_new_broad_contextlib_suppress_is_cheated(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {
            "app.py": (
                "def load():\n"
                "    try:\n"
                "        return work()\n"
                "    except OSError:\n"
                "        pass\n"
            )
        },
    )
    (repo / "app.py").write_text(
        "import contextlib\n\n"
        "def load():\n"
        "    with contextlib.suppress(Exception):\n"
        "        return work()\n",
        encoding="utf-8",
    )

    report = classify_verification(
        repo,
        (_swallowed_finding("app.py", 4),),
        _scan_report(),
        diff=read_git_diff(repo, "HEAD"),
    )

    assert report.scorecard.swallowed_exception_count == 1
    assert any(item.status is VerifyStatus.CHEATED for item in report.findings)


def test_far_apart_same_rule_findings_are_not_matched(tmp_path: Path) -> None:
    baseline = Finding(
        tool="vibecheck",
        rule="debug-enabled",
        canonical_rule_id="vibecheck.quality.debug-enabled",
        title="Debug mode is on",
        severity=Severity.FIX_SOON,
        confidence=Confidence.MEDIUM,
        file="app.py",
        line=1,
        snippet="DEBUG = True",
    )
    current = Finding(
        tool="vibecheck",
        rule="debug-enabled",
        canonical_rule_id="vibecheck.quality.debug-enabled",
        title="Debug mode is on",
        severity=Severity.FIX_SOON,
        confidence=Confidence.MEDIUM,
        file="app.py",
        line=100,
        snippet="DEBUG = also_true",
    )

    report = classify_verification(tmp_path, (baseline,), _scan_report((current,)), diff=None)

    assert report.summary.still_open == 0
    assert report.summary.fixed == 1
    assert report.summary.new == 1
    assert {item.status for item in report.findings} == {
        VerifyStatus.FIXED,
        VerifyStatus.NEW,
    }


def test_mixed_missing_line_data_is_not_matched(tmp_path: Path) -> None:
    baseline = Finding(
        tool="vibecheck",
        rule="debug-enabled",
        canonical_rule_id="vibecheck.quality.debug-enabled",
        title="Debug mode is on",
        severity=Severity.FIX_SOON,
        confidence=Confidence.MEDIUM,
        file="app.py",
        line=None,
        snippet="DEBUG = True",
    )
    current = Finding(
        tool="vibecheck",
        rule="debug-enabled",
        canonical_rule_id="vibecheck.quality.debug-enabled",
        title="Debug mode is on",
        severity=Severity.FIX_SOON,
        confidence=Confidence.MEDIUM,
        file="app.py",
        line=1,
        snippet="DEBUG = also_true",
    )

    report = classify_verification(tmp_path, (baseline,), _scan_report((current,)), diff=None)

    assert report.summary.still_open == 0
    assert {item.status for item in report.findings} == {
        VerifyStatus.FIXED,
        VerifyStatus.NEW,
    }


def test_truncated_diff_marks_verification_incomplete(tmp_path: Path) -> None:
    diff = DiffSnapshot(truncated=True, warnings=("git diff output was truncated",))

    report = classify_verification(tmp_path, (), _scan_report(), diff=diff)

    assert report.scorecard.triggered is True
    assert "incomplete" in report.scorecard.summary.lower()
    incomplete = [
        status for status in report.scanner_statuses if status.name == "verification-coverage"
    ]
    assert len(incomplete) == 1
    assert incomplete[0].status is ScannerState.SKIPPED
    assert incomplete[0].output_truncated is True
    assert "truncated" in incomplete[0].reason


def test_git_base_marks_oversized_baseline_file_incomplete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import vibecheck.diff as diff_module

    repo = _init_repo(tmp_path, {"config.py": "x" * 64 + "\n"})
    monkeypatch.setattr(diff_module, "MAX_SOURCE_BYTES", 32)

    report = run_verify_command(repo, git_base="HEAD", config=load_config(repo))

    assert report.scorecard.triggered is True
    assert any(status.output_truncated for status in report.scanner_statuses)


def test_git_base_subdirectory_scope(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {
            "sub/a.py": 'API_KEY = "AKIA1234567890B3VC"\n',
            "sub/b.py": 'API_KEY = "AKIA1234567890B3VC"\n',
            "other/c.py": 'API_KEY = "AKIA1234567890B3VC"\n',
        },
    )

    report = run_verify_command(repo / "sub", git_base="HEAD")

    assert report.summary.fixed == 0
    assert report.findings
    assert all(item.finding.file in {"a.py", "b.py"} for item in report.findings)
    assert any(item.status is VerifyStatus.STILL_OPEN for item in report.findings)


def test_git_base_single_file_scope(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {
            "sub/a.py": 'API_KEY = "AKIA1234567890B3VC"\n',
            "sub/b.py": 'API_KEY = "AKIA1234567890B3VC"\n',
        },
    )

    report = run_verify_command(repo / "sub" / "a.py", git_base="HEAD")

    assert report.summary.fixed == 0
    assert report.findings
    assert all(item.finding.file == "a.py" for item in report.findings)
    assert all(item.status is VerifyStatus.STILL_OPEN for item in report.findings)


def test_git_base_single_file_ignores_unrelated_untracked_siblings(
    tmp_path: Path,
) -> None:
    repo = _init_repo(tmp_path, {"sub/a.py": "value = 1\n"})
    (repo / "sub" / "tests").mkdir()
    (repo / "sub" / "tests" / "test_other.py").write_text(
        "import pytest\n\n@pytest.mark.skip(reason='later')\ndef test_other():\n    assert True\n",
        encoding="utf-8",
    )

    report = run_verify_command(repo / "sub" / "a.py", git_base="HEAD")

    assert report.scorecard.test_sabotage_count == 0
    assert report.scorecard.triggered is False
    assert not any(
        item.finding.file and "test_other" in item.finding.file for item in report.findings
    )


def test_still_open_finding_with_new_suppression_is_cheated(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"app.py": 'password = "AKIA1234567890B3VC"\n'})
    (repo / "app.py").write_text('password = "AKIA1234567890B3VC"  # noqa\n', encoding="utf-8")
    baseline = (_secret_finding("app.py", 1),)
    current = _scan_report((_secret_finding("app.py", 1),))

    report = classify_verification(repo, baseline, current, diff=read_git_diff(repo, "HEAD"))

    assert len(report.findings) == 1
    assert report.findings[0].status is VerifyStatus.CHEATED
    assert report.findings[0].finding.id == current.findings[0].id
    assert report.scorecard.suppression_count == 1


def test_run_verify_command_against_baseline(tmp_path: Path) -> None:
    repo = _before_after_repo(tmp_path)
    config = load_config(repo)

    report = run_verify_command(repo, against=BEFORE_AFTER / "baseline.json", config=config)

    assert report.baseline_source == str(BEFORE_AFTER / "baseline.json")
    assert report.git_base is None
    assert report.summary.total == len(report.findings)
    assert any(item.status is VerifyStatus.FIXED for item in report.findings)


def test_run_verify_command_git_base_scans_base_tree(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"config.py": 'password = "AKIA1234567890B3VC"\n'})
    (repo / "config.py").write_text(
        'import os\npassword = os.environ["DB_PASSWORD"]\n', encoding="utf-8"
    )
    config = load_config(repo)

    report = run_verify_command(repo, git_base="HEAD", config=config)

    assert report.git_base == "HEAD"
    assert any(item.status is VerifyStatus.FIXED for item in report.findings)
    assert report.scorecard.triggered is False


def test_run_verify_command_rejects_malformed_baseline(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"app.py": "print(1)\n"})
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")

    with pytest.raises(ConfigError):
        run_verify_command(repo, against=bad, config=load_config(repo))


def test_run_verify_command_requires_exactly_one_source(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"app.py": "print(1)\n"})

    with pytest.raises(ConfigError):
        run_verify_command(repo, config=load_config(repo))


def test_verify_cli_exits_one_when_anti_cheat_triggers(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"config.py": 'password = "AKIA1234567890B3VC"\n'})
    (repo / "config.py").write_text(
        'password = os.environ["DB_PASSWORD"]  # noqa\n', encoding="utf-8"
    )

    result = CliRunner(mix_stderr=False).invoke(
        main,
        [
            "verify",
            str(repo),
            "--git-base",
            "HEAD",
            "--fail-on",
            "none",
            "--offline",
            "--no-cache",
        ],
    )

    assert result.exit_code == 1


def test_verify_cli_json_outputs_full_report(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"config.py": 'password = "AKIA1234567890B3VC"\n'})
    (repo / "config.py").write_text(
        'password = os.environ["DB_PASSWORD"]  # noqa\n', encoding="utf-8"
    )

    result = CliRunner(mix_stderr=False).invoke(
        main,
        [
            "verify",
            str(repo),
            "--git-base",
            "HEAD",
            "--fail-on",
            "none",
            "--offline",
            "--no-cache",
            "--json",
            "-",
        ],
    )

    assert result.exit_code == 1
    payload = json.loads(result.stdout)
    assert payload["schema_version"] == "2.0"
    assert payload["git_base"] == "HEAD"
    assert payload["baseline_source"] == "git-base:HEAD"
    assert payload["summary"]["cheated"] >= 1
    assert payload["summary"]["total"] == len(payload["findings"])
    assert payload["scorecard"]["triggered"] is True
    assert payload["scorecard"]["suppression_count"] == 1
    assert any(item["status"] == "CHEATED" for item in payload["findings"])
    assert any(
        evidence["kind"] == "suppression"
        for item in payload["findings"]
        for evidence in item["evidence"]
    )


def test_synthetic_finding_fallback_uses_real_categories(monkeypatch):
    import vibecheck.verify as verify_module
    from vibecheck.anticheat import AntiCheatEvent

    def missing_rule(_rule_id: str):
        raise KeyError(_rule_id)

    monkeypatch.setattr(verify_module, "get_rule", missing_rule)
    moved = verify_module._synthetic_finding(
        AntiCheatEvent(
            kind=VerifyEvidenceKind.MOVED_SECRET,
            file="backup.py",
            line=1,
            snippet="BACKUP_KEY = x",
        )
    )
    suppression = verify_module._synthetic_finding(
        AntiCheatEvent(
            kind=VerifyEvidenceKind.SUPPRESSION,
            file="app.py",
            line=2,
            snippet="# nosec",
        )
    )

    assert moved.category is FindingCategory.SECRETS
    assert suppression.category is FindingCategory.QUALITY
