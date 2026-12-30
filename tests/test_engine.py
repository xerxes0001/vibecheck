"""Tests for the deterministic parallel scan engine."""

from __future__ import annotations

import dataclasses
import json
import sys
import time
from pathlib import Path

import pytest

from vibecheck.cache import cache_key, config_digest
from vibecheck.config import load_config
from vibecheck.engine import run_scan
from vibecheck.models import (
    Confidence,
    Finding,
    FindingCategory,
    ScannerKind,
    ScannerState,
    Severity,
)
from vibecheck.runners.base import RunnerContext, ToolResult, run_tool

SECRET = "AKIA" + "1234567890" + "B3VCAB"


class DelayCheck:
    version = "1"
    rule_ids = ("test.rule-a",)

    def __init__(self, name: str, delay: float, finding: Finding | None = None) -> None:
        self.name = name
        self.delay = delay
        self.finding = finding

    def run(self, context: RunnerContext) -> list[Finding]:
        time.sleep(self.delay)
        return [self.finding] if self.finding else []


class FakeRunner:
    version = "1"
    rule_ids: tuple[str, ...] = ()

    def __init__(self, name: str, result: ToolResult) -> None:
        self.name = name
        self.result = result

    def applicability(self, context: RunnerContext) -> str | None:
        return None

    def run(self, context: RunnerContext) -> ToolResult:
        return self.result


def finding(rule: str = "hardcoded-secret") -> Finding:
    return Finding(
        tool="vibecheck",
        rule=rule,
        canonical_rule_id="vibecheck.secrets.hardcoded",
        title="Hardcoded secret",
        severity=Severity.FIX_NOW,
        confidence=Confidence.HIGH,
        category=FindingCategory.SECRETS,
        file="app.py",
        line=3,
        snippet='KEY = "' + SECRET + '"',
        plain_explanation="A credential is in the code.",
        what_could_happen="Anyone can use it.",
        fix_prompt="Use an environment variable.",
    )


def make_project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    root.mkdir()
    (root / "app.py").write_text('KEY = "' + SECRET + '"\n', encoding="utf-8")
    (root / "requirements.txt").write_text("flask==3.0.0\n", encoding="utf-8")
    return root


def make_config(root: Path, **overrides):
    config = load_config(root)
    return dataclasses.replace(config, **overrides)


def test_results_are_stable_despite_completion_order(tmp_path):
    root = make_project(tmp_path)
    checks = [
        DelayCheck("slow", 0.08, finding("rule-a")),
        DelayCheck("fast", 0.0, finding("rule-b")),
        DelayCheck("medium", 0.03, finding("rule-c")),
    ]
    config = make_config(root, cache_enabled=False)

    forward = run_scan(root, config=config, checks=checks, runners=[])
    reverse = run_scan(root, config=config, checks=list(reversed(checks)), runners=[])

    assert [item.id for item in forward.findings] == [
        item.id for item in reverse.findings
    ]
    assert [status.name for status in forward.scanner_statuses] == [
        "fast",
        "medium",
        "slow",
    ]


def test_scanner_states_appear_in_statuses_and_mark_incomplete(tmp_path):
    root = make_project(tmp_path)
    runners = [
        FakeRunner("missing-one", ToolResult(status=ScannerState.MISSING, reason="not installed")),
        FakeRunner("timeout-one", ToolResult(status=ScannerState.TIMED_OUT, reason="timed out")),
        FakeRunner("failed-one", ToolResult(status=ScannerState.FAILED, reason="crashed")),
        FakeRunner("skipped-one", ToolResult(status=ScannerState.SKIPPED, reason="not applicable")),
        FakeRunner("ran-one", ToolResult(status=ScannerState.RAN)),
    ]
    config = make_config(root, cache_enabled=False)

    report = run_scan(root, config=config, checks=[], runners=runners)

    by_name = {status.name: status for status in report.scanner_statuses}
    assert by_name["missing-one"].status is ScannerState.MISSING
    assert by_name["timeout-one"].status is ScannerState.TIMED_OUT
    assert by_name["failed-one"].status is ScannerState.FAILED
    assert by_name["skipped-one"].status is ScannerState.SKIPPED
    assert by_name["ran-one"].status is ScannerState.RAN
    assert report.summary.incomplete is True
    assert report.scanner_statuses[0].kind is ScannerKind.EXTERNAL
    assert by_name["missing-one"].reason == "not installed"


def test_failed_and_missing_are_counted_in_the_summary(tmp_path):
    root = make_project(tmp_path)
    runners = [
        FakeRunner("missing-one", ToolResult(status=ScannerState.MISSING)),
        FakeRunner("failed-one", ToolResult(status=ScannerState.FAILED)),
        FakeRunner("skipped-one", ToolResult(status=ScannerState.SKIPPED)),
        FakeRunner("ran-one", ToolResult(status=ScannerState.RAN)),
    ]
    config = make_config(root, cache_enabled=False)

    report = run_scan(root, config=config, checks=[], runners=runners)

    assert report.summary.scanners_ran == 1
    assert report.summary.scanners_missing == 1
    assert report.summary.scanners_failed == 1
    assert report.summary.scanners_skipped == 1
    assert report.summary.scanners_timed_out == 0
    assert report.summary.incomplete is True


def test_global_deadline_cancels_pending_work(tmp_path):
    root = make_project(tmp_path)
    checks = [DelayCheck("slow", 1.0)]
    config = make_config(
        root, cache_enabled=False, scan_timeout_seconds=0.05, concurrency=1
    )

    started = time.monotonic()
    report = run_scan(root, config=config, checks=checks, runners=[])
    elapsed = time.monotonic() - started

    assert elapsed < 1.0
    assert report.summary.incomplete is True
    timed_out = [
        status for status in report.scanner_statuses if status.status is ScannerState.TIMED_OUT
    ]
    assert timed_out


def test_blocking_child_runner_times_out(tmp_path):
    root = make_project(tmp_path)

    class BlockingRunner:
        name = "blocking"
        version = "1"
        rule_ids: tuple[str, ...] = ()

        def applicability(self, context):
            return None

        def run(self, context):
            return run_tool(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                cwd=context.root,
                timeout=context.config.runner_timeout_seconds,
                max_output_bytes=1024,
                deadline_monotonic=context.deadline_monotonic,
            )

    config = make_config(
        root,
        cache_enabled=False,
        runner_timeout_seconds=0.05,
        scan_timeout_seconds=60.0,
    )
    started = time.monotonic()
    report = run_scan(root, config=config, checks=[], runners=[BlockingRunner()])
    elapsed = time.monotonic() - started

    assert elapsed < 5
    status = report.scanner_statuses[0]
    assert status.status is ScannerState.TIMED_OUT
    assert report.summary.incomplete is True


def test_redacted_cache_never_stores_paths_or_secrets(tmp_path):
    root = make_project(tmp_path)
    cache_dir = tmp_path / "cache"
    checks = [DelayCheck("secret-check", 0.0, finding())]
    config = make_config(
        root, cache_enabled=True, cache_dir=cache_dir, offline=True
    )

    report = run_scan(root, config=config, checks=checks, runners=[])
    assert report.findings

    blobs = list(cache_dir.glob("*.json"))
    assert blobs
    raw = blobs[0].read_text(encoding="utf-8")
    assert SECRET not in raw
    assert str(root) not in raw
    assert (root / "app.py").resolve().as_posix() not in raw


def test_second_scan_hits_the_cache_and_preserves_findings(tmp_path):
    root = make_project(tmp_path)
    cache_dir = tmp_path / "cache"
    calls = []

    class CountingCheck:
        name = "counting"
        version = "1"
        rule_ids = ("test.rule",)

        def run(self, context):
            calls.append(1)
            return [finding()]

    config = make_config(
        root, cache_enabled=True, cache_dir=cache_dir, offline=True
    )

    first = run_scan(root, config=config, checks=[CountingCheck()], runners=[])
    second = run_scan(root, config=config, checks=[CountingCheck()], runners=[])

    assert len(calls) == 1
    assert second.scanner_statuses[0].status is ScannerState.CACHED
    assert second.findings[0].id == first.findings[0].id
    assert second.summary.scanners_ran == 1


def test_cache_hit_never_upgrades_a_skipped_result(tmp_path):
    root = make_project(tmp_path)
    cache_dir = tmp_path / "cache"
    key = cache_key("counting", "1", config_digest(make_config(root)), [])

    cache_dir.mkdir()
    (cache_dir / f"{key}.json").write_text(
        json.dumps(
            {
                "version": "cache-v1",
                "key": key,
                "task": "counting",
                "status": "skipped",
                "findings": [],
                "findings_count": 0,
                "created_at": time.time(),
            }
        ),
        encoding="utf-8",
    )

    class SkippingRunner:
        name = "counting"
        version = "1"
        rule_ids = ()

        def applicability(self, context):
            return None

        def run(self, context):
            return ToolResult(status=ScannerState.SKIPPED, reason="not applicable")

    config = make_config(
        root, cache_enabled=True, cache_dir=cache_dir, offline=True
    )
    report = run_scan(root, config=config, checks=[], runners=[SkippingRunner()])

    assert report.scanner_statuses[0].status is ScannerState.SKIPPED


def test_profile_detects_languages_frameworks_and_file_counts(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    (root / "requirements.txt").write_text("flask==3.0.0\n", encoding="utf-8")
    (root / "app.py").write_text("x = 1\n", encoding="utf-8")
    (root / ".git").mkdir()
    config = make_config(root, cache_enabled=False)

    report = run_scan(root, config=config, checks=[], runners=[])

    assert report.profile.languages == ("python",)
    assert "flask" in report.profile.frameworks
    assert "requirements.txt" in report.profile.package_files
    assert report.profile.is_git_repo is True
    assert report.profile.file_count >= 1
    assert report.profile.root == "."


def test_readiness_states_are_derived_from_findings(tmp_path):
    root = make_project(tmp_path)
    config = make_config(root, cache_enabled=False)

    secret_report = run_scan(
        root, config=config, checks=[DelayCheck("secret", 0.0, finding())], runners=[]
    )
    clean_report = run_scan(root, config=config, checks=[], runners=[])

    assert secret_report.readiness.state.value == "DO NOT DEPLOY — CRITICAL LEAKS"
    assert secret_report.readiness.critical_secret_count == 1
    assert secret_report.readiness.fix_now_count == 1
    assert secret_report.readiness.reasons
    assert clean_report.readiness.state.value == "READY TO SHIP"


def test_rule_overrides_change_severity_and_disabled_rules_drop(tmp_path):
    root = make_project(tmp_path)
    base = make_config(root, cache_enabled=False)
    from vibecheck.config import RuleOverride

    config = dataclasses.replace(
        base,
        rule_overrides={
            "vibecheck.secrets.hardcoded": RuleOverride(
                severity=Severity.MINOR, confidence=Confidence.LOW
            )
        },
    )
    report = run_scan(
        root, config=config, checks=[DelayCheck("secret", 0.0, finding())], runners=[]
    )
    assert report.findings[0].severity is Severity.MINOR
    assert report.findings[0].confidence is Confidence.LOW

    disabled = dataclasses.replace(
        base, disabled_rules=frozenset({"vibecheck.secrets.hardcoded"})
    )
    empty = run_scan(
        root, config=disabled, checks=[DelayCheck("secret", 0.0, finding())], runners=[]
    )
    assert empty.findings == ()


def test_report_is_serializable_scan_report(tmp_path):
    import json

    from vibecheck.models import model_to_dict

    root = make_project(tmp_path)
    config = make_config(root, cache_enabled=False)
    report = run_scan(
        root, config=config, checks=[DelayCheck("secret", 0.0, finding())], runners=[]
    )

    payload = model_to_dict(report)
    assert payload["schema_version"] == "2.0"
    assert json.dumps(payload)
    assert report.generated_at.endswith("Z")


def test_offline_skips_network_capable_runners(tmp_path, monkeypatch):
    import subprocess

    from vibecheck.runners.base import context_for_root
    from vibecheck.runners.npm_audit import npm_audit_runner
    from vibecheck.runners.pip_audit import pip_audit_runner

    root = make_project(tmp_path)
    (root / "package-lock.json").write_text("{}", encoding="utf-8")
    config = make_config(root, offline=True, cache_enabled=False)
    context = context_for_root(root, config=config)

    assert npm_audit_runner.applicability(context) == "offline mode"
    assert pip_audit_runner.applicability(context) == "offline mode"

    launches = []

    def fail_popen(*args, **kwargs):
        launches.append(args)
        raise AssertionError("a network-capable scanner was launched offline")

    monkeypatch.setattr(subprocess, "Popen", fail_popen)
    report = run_scan(
        root,
        config=config,
        checks=[],
        runners=[pip_audit_runner, npm_audit_runner],
    )

    assert launches == []
    assert all(
        status.status is ScannerState.SKIPPED for status in report.scanner_statuses
    )
    assert all("offline" in status.reason for status in report.scanner_statuses)


def test_target_config_cannot_point_cache_into_the_target(tmp_path):
    from vibecheck.config import ConfigError

    root = make_project(tmp_path)
    cache = root / ".vibecheck-cache"
    (root / "vibecheck.toml").write_text(
        f'schema_version = 1\n[scan]\ncache_dir = "{cache.as_posix()}"\n',
        encoding="utf-8",
    )

    with pytest.raises(ConfigError):
        load_config(root)


def test_explicit_cache_dir_inside_target_is_rejected_and_tree_unchanged(tmp_path):
    from vibecheck.config import ConfigError

    root = make_project(tmp_path)
    before = sorted(path.relative_to(root).as_posix() for path in root.rglob("*"))
    config = make_config(root, cache_enabled=True, cache_dir=root / ".vibecheck-cache")

    with pytest.raises(ConfigError):
        run_scan(root, config=config, checks=[], runners=[])

    after = sorted(path.relative_to(root).as_posix() for path in root.rglob("*"))
    assert before == after


def test_skipped_scanner_marks_scan_incomplete_and_blocks_readiness(tmp_path):
    from vibecheck.models import DeployState

    root = make_project(tmp_path)
    runner = FakeRunner(
        "skipped-only",
        ToolResult(status=ScannerState.SKIPPED, reason="not applicable"),
    )

    report = run_scan(
        root, config=make_config(root, cache_enabled=False), checks=[], runners=[runner]
    )

    assert report.summary.incomplete is True
    assert report.summary.scanners_skipped == 1
    assert report.readiness.state is not DeployState.READY_TO_SHIP
    assert report.readiness.incomplete is True
    assert any("incomplete" in reason for reason in report.readiness.reasons)


def test_cache_key_preserves_duplicate_content_digests():
    digest = config_digest(make_config(Path(".")))

    assert cache_key("task", "1", digest, ["abc", "abc"]) != cache_key(
        "task", "1", digest, ["abc"]
    )
    assert cache_key("task", "1", digest, ["abc", "abc"]) == cache_key(
        "task", "1", digest, ["abc", "abc"]
    )


def test_adding_duplicate_content_file_invalidates_the_cache(tmp_path):
    root = make_project(tmp_path)
    cache_dir = tmp_path / "cache"
    config = make_config(root, cache_enabled=True, cache_dir=cache_dir, offline=True)

    class PerFileCheck:
        name = "per-file"
        version = "1"
        rule_ids = ("vibecheck.quality.placeholder",)

        def run(self, context):
            return [
                Finding(
                    tool="vibecheck",
                    rule="placeholder-marker",
                    canonical_rule_id="vibecheck.quality.placeholder",
                    title="Placeholder",
                    severity=Severity.FIX_SOON,
                    confidence=Confidence.HIGH,
                    category=FindingCategory.QUALITY,
                    file=source.relative,
                    line=1,
                    snippet=source.relative,
                )
                for source in context.files.all_files
            ]

    first = run_scan(root, config=config, checks=[PerFileCheck()], runners=[])
    assert first.scanner_statuses[0].status is ScannerState.RAN
    first_count = len(first.findings)
    assert first_count >= 1

    (root / "copy.py").write_text('KEY = "' + SECRET + '"\n', encoding="utf-8")
    second = run_scan(root, config=config, checks=[PerFileCheck()], runners=[])

    assert second.scanner_statuses[0].status is ScannerState.RAN
    assert len(second.findings) == first_count + 1


def test_report_redacts_secret_shaped_target_and_filenames(tmp_path):
    import json

    from vibecheck.models import model_to_dict

    token = "AKIA" + "1234567890" + "B3VCAB"
    root = tmp_path / f"project-{token}"
    root.mkdir()
    (root / f"{token}.py").write_text("# TODO: finish this\n", encoding="utf-8")
    config = make_config(root, cache_enabled=False, offline=True)

    report = run_scan(root, config=config, checks=None, runners=[])

    blob = json.dumps(model_to_dict(report))
    assert token not in blob
    assert report.findings
    assert report.findings[0].file is not None
    assert token not in report.findings[0].file
    assert token not in report.target


def test_ai_requested_without_reviewer_reports_a_skip(tmp_path):
    from vibecheck.config import ScanOverrides
    from vibecheck.models import AIState

    root = make_project(tmp_path)
    report = run_scan(
        root,
        config=make_config(root, cache_enabled=False),
        overrides=ScanOverrides(
            offline=True, ai_requested=True, ai_dry_run=True
        ),
        checks=[],
        runners=[],
    )

    assert report.ai.requested is True
    assert report.ai.dry_run is True
    assert report.ai.status is AIState.SKIPPED
    assert report.ai.reason


def test_ai_reviewer_findings_are_merged_into_the_report(tmp_path):
    from vibecheck.config import ScanOverrides
    from vibecheck.models import AIScanStatus, AIState

    root = make_project(tmp_path)
    seen = {}

    class FakeReviewer:
        def review(self, report, files, *, dry_run):
            seen["dry_run"] = dry_run
            return (
                [
                    Finding(
                        tool="ai",
                        rule="ai-slug",
                        canonical_rule_id="vibecheck.ai.slug",
                        title="AI finding",
                        severity=Severity.FIX_SOON,
                        confidence=Confidence.LOW,
                        category=FindingCategory.QUALITY,
                        file="app.py",
                        line=1,
                        snippet="ai snippet",
                    )
                ],
                AIScanStatus(
                    requested=True,
                    dry_run=dry_run,
                    status=AIState.COMPLETED,
                    provider="fake",
                    model="fake-model",
                    files_considered=1,
                ),
            )

    report = run_scan(
        root,
        config=make_config(root, cache_enabled=False),
        overrides=ScanOverrides(ai_requested=True, ai_dry_run=True),
        ai_reviewer=FakeReviewer(),
        checks=[],
        runners=[],
    )

    assert seen["dry_run"] is True
    assert report.ai.status is AIState.COMPLETED
    assert any(item.tool == "ai" for item in report.findings)


def test_check_warnings_recorded_during_scan_reach_the_report_profile(tmp_path):
    from vibecheck.checks.manifest_parsers import record_file_warning

    root = make_project(tmp_path)

    class WarnCheck:
        name = "warn-check"
        version = "1"
        rule_ids = ()

        def run(self, context):
            record_file_warning(context.files, "manifest warning from a check")
            return []

    report = run_scan(
        root,
        config=make_config(root, cache_enabled=False),
        checks=[WarnCheck()],
        runners=[],
    )

    assert "manifest warning from a check" in report.profile.warnings


def test_offline_typosquat_check_runs_through_the_engine(tmp_path):
    from vibecheck.checks.nonexistent_packages import nonexistent_packages_check

    root = tmp_path / "project"
    root.mkdir()
    (root / "requirements.txt").write_text(
        "requests==2.31.0\nreqeusts==2.31.0\n", encoding="utf-8"
    )

    report = run_scan(
        root,
        config=make_config(root, offline=True, cache_enabled=False),
        checks=[nonexistent_packages_check],
        runners=[],
    )

    by_name = {status.name: status.status for status in report.scanner_statuses}
    assert by_name["nonexistent-packages"] is ScannerState.RAN
    assert any(
        item.canonical_rule_id == "vibecheck.supply-chain.typosquat"
        for item in report.findings
    )


def test_ai_findings_and_failures_do_not_change_static_readiness(tmp_path):
    from vibecheck.config import ScanOverrides
    from vibecheck.models import AIScanStatus, AIState

    root = tmp_path / "project"
    root.mkdir()
    (root / "app.py").write_text("print('hello')\n", encoding="utf-8")
    config = make_config(root, cache_enabled=False)

    static = run_scan(root, config=config, checks=[], runners=[])

    class Reviewer:
        def review(self, report, files, *, dry_run):
            return (
                [finding()],
                AIScanStatus(
                    requested=True,
                    dry_run=False,
                    status=AIState.COMPLETED,
                    reason="ok",
                ),
            )

    with_ai = run_scan(
        root,
        config=config,
        overrides=ScanOverrides(ai_requested=True),
        ai_reviewer=Reviewer(),
        checks=[],
        runners=[],
    )
    with_failure = run_scan(
        root,
        config=config,
        overrides=ScanOverrides(ai_requested=True),
        ai_reviewer=type(
            "BrokenReviewer",
            (),
            {"review": lambda self, report, files, *, dry_run: 1 / 0},
        )(),
        checks=[],
        runners=[],
    )

    assert with_ai.readiness == static.readiness
    assert with_ai.summary.total == 1
    assert with_ai.summary.incomplete is False
    assert with_failure.readiness == static.readiness
    assert with_failure.summary.incomplete is True


def test_offline_package_registry_is_skipped_and_marks_the_scan_incomplete(tmp_path):
    from vibecheck.checks.nonexistent_packages import nonexistent_packages_check
    from vibecheck.models import DeployState

    root = tmp_path / "project"
    root.mkdir()
    (root / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")

    report = run_scan(
        root,
        config=make_config(root, offline=True, cache_enabled=False),
        checks=[nonexistent_packages_check],
        runners=[],
    )

    by_name = {status.name: status for status in report.scanner_statuses}
    assert by_name["nonexistent-packages"].status is ScannerState.RAN
    assert by_name["package-registry"].status is ScannerState.SKIPPED
    assert "offline" in by_name["package-registry"].reason
    assert report.summary.incomplete is True
    assert report.readiness.incomplete is True
    assert report.readiness.state is not DeployState.READY_TO_SHIP


def test_unknown_online_package_lookups_fail_the_registry_status(tmp_path):
    from vibecheck.checks.nonexistent_packages import NonexistentPackagesCheck

    root = tmp_path / "project"
    root.mkdir()
    (root / "requirements.txt").write_text("mysterypkg==1.0\n", encoding="utf-8")

    check = NonexistentPackagesCheck(lookup=lambda name, ecosystem: None)
    report = run_scan(
        root,
        config=make_config(root, cache_enabled=False),
        checks=[check],
        runners=[],
    )

    by_name = {status.name: status for status in report.scanner_statuses}
    assert by_name["package-registry"].status is ScannerState.FAILED
    assert "lookup" in by_name["package-registry"].reason
    assert report.summary.incomplete is True
    assert report.readiness.incomplete is True


def test_confirmed_online_package_lookups_keep_the_registry_status_complete(tmp_path):
    from vibecheck.checks.nonexistent_packages import NonexistentPackagesCheck

    root = tmp_path / "project"
    root.mkdir()
    (root / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")

    check = NonexistentPackagesCheck(lookup=lambda name, ecosystem: True)
    report = run_scan(
        root,
        config=make_config(root, cache_enabled=False),
        checks=[check],
        runners=[],
    )

    by_name = {status.name: status for status in report.scanner_statuses}
    assert by_name["package-registry"].status is ScannerState.RAN
    assert report.summary.incomplete is False
