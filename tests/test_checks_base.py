"""Tests for the built-in check protocol, helpers, and discovery."""

from __future__ import annotations

import ast
import time
from pathlib import Path

import pytest

from vibecheck.checks import iter_checks, run_checks, validate_checks
from vibecheck.checks.base import (
    CheckContext,
    CheckResult,
    SourceFile,
    fix_prompt_for,
    line_of,
    make_finding,
    parse_python,
)
from vibecheck.config import load_config
from vibecheck.filesystem import FileIndex
from vibecheck.models import (
    Confidence,
    FindingCategory,
    ScannerKind,
    ScannerState,
    ScannerStatus,
    Severity,
)
from vibecheck.redaction import mask_secret

SECRET = "AKIA" + "1234567890" + "B3VCAB"


def test_make_finding_derives_canonical_identity_and_redacts_snippet():
    finding = make_finding(
        check="hardcoded-secrets",
        rule="hardcoded-secret",
        title="Hardcoded secret",
        severity=Severity.FIX_NOW,
        confidence=Confidence.HIGH,
        category=FindingCategory.SECRETS,
        file="./app.py",
        line=3,
        snippet=f'KEY = "{SECRET}"',
        explanation="A credential is written in the code.",
        impact="Anyone can use it.",
        fix_prompt="Use an environment variable.",
    )

    assert finding.canonical_rule_id == "vibecheck.secrets.hardcoded"
    assert finding.id.startswith("vc_")
    assert len(finding.fingerprint) == 64
    assert finding.tool == "vibecheck"
    assert finding.file == "app.py"
    assert SECRET not in finding.snippet
    assert mask_secret(SECRET) in finding.snippet


def test_make_finding_supports_v1_calls_without_new_arguments():
    finding = make_finding(
        check="debug-and-cors",
        rule="cors-open",
        title="CORS is open",
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        file="server.js",
        line=2,
        explanation="Cors allows everything.",
        impact="Any site can call the API.",
        fix_prompt="List allowed origins.",
    )

    assert finding.canonical_rule_id == "vibecheck.auth.open-cors"
    assert finding.category is FindingCategory.AUTH
    assert finding.severity.value == "fix_soon"


def test_iter_checks_is_sorted_by_name():
    checks = iter_checks()

    assert checks == tuple(sorted(checks, key=lambda check: check.name))
    assert len(checks) >= 9


def test_iter_checks_declares_versions_and_rule_ids():
    for check in iter_checks():
        assert isinstance(check.name, str) and check.name
        assert isinstance(check.version, str) and check.version
        assert isinstance(check.rule_ids, tuple)
        assert all(rule_id.startswith("vibecheck.") for rule_id in check.rule_ids)


def test_duplicate_check_names_fail_loudly():
    duplicate = iter_checks()[0]

    with pytest.raises(RuntimeError, match="duplicate check"):
        validate_checks((duplicate, duplicate))


def test_duplicate_rule_ids_fail_loudly():
    class One:
        name = "one"
        version = "1"
        rule_ids = ("vibecheck.secrets.hardcoded",)

        def run(self, context):
            return []

    class Two:
        name = "two"
        version = "1"
        rule_ids = ("vibecheck.secrets.hardcoded",)

        def run(self, context):
            return []

    with pytest.raises(RuntimeError, match="duplicate rule"):
        validate_checks((One(), Two()))


def test_modules_outside_vibecheck_checks_are_never_imported(monkeypatch):
    import importlib

    imported: list[str] = []
    real = importlib.import_module

    def tracking(name, package=None):
        imported.append(name)
        return real(name, package)

    monkeypatch.setattr(importlib, "import_module", tracking)

    iter_checks()

    assert imported
    assert all(name.startswith("vibecheck.checks.") for name in imported)


def test_context_file_iteration_raises_at_deadline(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    config = load_config(tmp_path)
    index = FileIndex(root=tmp_path, files=(), deadline_monotonic=time.monotonic() - 1)
    context = CheckContext(root=tmp_path, profile=None, config=config, files=index)  # type: ignore[arg-type]

    from vibecheck.filesystem import ScanInterrupted

    with pytest.raises(ScanInterrupted):
        list(context.files.iter_text((".py",)))


def test_parse_python_and_line_of():
    source = SourceFile(
        path=Path("app.py"),
        relative="app.py",
        size=8,
        sha256="0" * 64,
        text="x = 1\n",
    )
    broken = SourceFile(
        path=Path("bad.py"),
        relative="bad.py",
        size=4,
        sha256="0" * 64,
        text="def (\n",
    )

    tree = parse_python(source)

    assert isinstance(tree, ast.Module)
    assert line_of(source, tree.body[0]) == 1
    assert parse_python(broken) is None


def test_fix_prompt_for_names_location_and_problem():
    prompt = fix_prompt_for("app.py:3", "remove the secret.")

    assert "app.py:3" in prompt
    assert "remove the secret." in prompt


def test_check_result_is_frozen_with_status_and_findings():
    status = ScannerStatus(
        name="demo",
        kind=ScannerKind.BUILTIN,
        status=ScannerState.RAN,
        findings_count=0,
    )
    result = CheckResult(status=status)

    assert result.findings == ()
    import dataclasses

    with pytest.raises(dataclasses.FrozenInstanceError):
        result.status = status  # type: ignore[misc]


def test_run_checks_returns_status_models():
    findings, statuses = run_checks(Path(__file__).resolve().parent, offline=True)

    assert isinstance(findings, list)
    assert statuses
    assert all(isinstance(status, ScannerStatus) for status in statuses)
    packages = [status for status in statuses if status.name == "nonexistent-packages"]
    assert packages and packages[0].status is ScannerState.RAN


def test_run_checks_propagates_check_result_extra_status(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")

    _, statuses = run_checks(tmp_path, offline=True)

    by_name = {status.name: status for status in statuses}
    assert "nonexistent-packages" in by_name
    assert by_name["package-registry"].status is ScannerState.SKIPPED
    assert "offline" in by_name["package-registry"].reason
