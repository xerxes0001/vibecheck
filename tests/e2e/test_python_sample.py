"""Live end-to-end tests for the deliberately buggy Python sample."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from tests.helpers import (
    ALL_FAKE_SECRETS,
    FAKE_AWS_KEY,
    FAKE_DB_PASSWORD,
    assert_fault_caught,
    assert_no_unqualified_clean_claim,
    assert_secrets_absent,
    collect_text_files,
    copy_sample,
    load_expected,
    located_line,
    phase_faults,
    require_network,
    require_tool,
    run_cli,
    tool_available,
    tree_digest,
)

EXPECTED_KEYS = {
    "schema_version",
    "vibecheck_version",
    "generated_at",
    "scanned_folder",
    "modes",
    "summary",
    "checks",
    "findings",
    "warnings",
}
SCANNER_ORDER = [
    "ruff",
    "bandit",
    "pip-audit",
    "eslint",
    "npm-audit",
    "semgrep",
    "gitleaks",
]


def _load_report(out_dir: Path) -> tuple[dict[str, Any], str]:
    json_path = out_dir / "findings.json"
    assert json_path.is_file(), "findings.json was not written"
    raw = json_path.read_text(encoding="utf-8")
    payload = json.loads(raw)
    return payload, raw


def _checks_by_tool(payload: dict[str, Any]) -> dict[str, dict[str, Any]]:
    checks = payload["checks"]
    assert isinstance(checks, list)
    return {check["tool"]: check for check in checks}


def _assert_schema_and_order(payload: dict[str, Any]) -> dict[str, dict[str, Any]]:
    assert EXPECTED_KEYS <= set(payload)
    summary = payload["summary"]
    for key in ("complete", "total", "fix_now", "fix_soon", "minor", "possible", "checks"):
        assert key in summary
    for key in ("ran", "skipped", "failed", "not_applicable", "not_run"):
        assert key in summary["checks"]
    checks = payload["checks"]
    assert isinstance(checks, list)
    assert [check["tool"] for check in checks[:7]] == SCANNER_ORDER
    own_checks = checks[7:]
    assert len(own_checks) == 9
    assert [check["tool"] for check in own_checks] == [f"own/C{i}" for i in range(1, 10)]
    assert all(check["kind"] == "check" for check in own_checks)
    assert all(check["kind"] == "scanner" for check in checks[:7])

    counts = summary["checks"]
    assert counts["ran"] + counts["skipped"] + counts["failed"] + counts["not_applicable"] == len(
        checks
    )
    assert counts["not_run"] == counts["skipped"] + counts["failed"]
    assert summary["total"] == len(payload["findings"])
    assert summary["complete"] is (counts["not_run"] == 0)
    assert summary["fix_now"] + summary["fix_soon"] + summary["minor"] == summary["total"]

    for finding in payload["findings"]:
        file_name = finding["file"]
        assert isinstance(file_name, str) and file_name
        assert not file_name.startswith("/")
        assert ".." not in file_name.split("/")
        assert "\\" not in file_name
        assert isinstance(finding["line"], int) and finding["line"] >= 1
    return _checks_by_tool(payload)


def _assert_no_secret_leaks(
    stdout: str,
    stderr: str,
    out_dir: Path,
    json_raw: str,
    secrets: tuple[str, ...] = ALL_FAKE_SECRETS,
) -> None:
    assert_secrets_absent("stdout", stdout, secrets)
    assert_secrets_absent("stderr", stderr, secrets)
    assert_secrets_absent("findings.json", json_raw, secrets)
    for name, text in collect_text_files(out_dir).items():
        assert_secrets_absent(f"output file {name}", text, secrets)


def _assert_honest_terminal(stdout: str) -> None:
    assert_no_unqualified_clean_claim(stdout, incomplete=True)
    assert re.search(r"\b\d+\s+checks?\s+did not run\b", stdout), stdout
    assert "static checks only" in stdout.lower()
    assert "cannot prove" in stdout.lower()
    assert "all clean" not in stdout.lower()


def _assert_folder_unchanged(sample_copy: Path, before_digest: str) -> None:
    assert tree_digest(sample_copy) == before_digest


def _assert_phase_faults(
    payload: dict[str, Any], sample: Path, faults: list[dict[str, Any]]
) -> None:
    for fault in faults:
        # Bandit reports some tests (e.g. B105, B608) at MEDIUM confidence, so
        # merge lowers them to possible; the manifest records each phase's
        # expected confidence and rule/source alternatives.
        assert_fault_caught(payload, sample, fault)


def _assert_semgrep_outcome(checks: dict[str, dict[str, Any]]) -> bool:
    """Assert Semgrep status honestly and return whether it actually ran."""
    if tool_available("semgrep"):
        assert checks["semgrep"]["status"] == "ran"
        assert checks["semgrep"].get("version")
        return True
    assert checks["semgrep"]["status"] == "skipped"
    assert checks["semgrep"]["reason_code"] == "tool_missing"
    assert checks["semgrep"]["reason"]
    return False


def _assert_gitleaks_outcome(checks: dict[str, dict[str, Any]]) -> None:
    """Allow Gitleaks to be absent only when it is truly not installed."""
    if tool_available("gitleaks"):
        assert checks["gitleaks"]["status"] == "ran"
        assert checks["gitleaks"].get("version")
    else:
        assert checks["gitleaks"]["status"] == "skipped"
        assert checks["gitleaks"]["reason_code"] == "tool_missing"
        assert checks["gitleaks"]["reason"]


def _assert_py01_finding(
    payload: dict[str, Any], sample: Path, faults: list[dict[str, Any]]
) -> None:
    fault = next(item for item in faults if item["id"] == "PY-01")
    finding = assert_fault_caught(payload, sample, fault)
    assert finding["rule"] == "gitleaks/vibecheck-aws-access-token"
    assert "gitleaks/vibecheck-aws-access-token" in finding["sources"]
    assert finding["line"] == located_line(sample, fault)
    assert finding["severity"] == "fix_now"
    assert finding["confidence"] == "high"
    snippet = finding["snippet"]
    assert snippet
    assert "[REDACTED]" in snippet or "*" in snippet
    assert FAKE_AWS_KEY not in snippet


def _assert_py04_and_py12_findings(
    payload: dict[str, Any],
    sample: Path,
    faults: list[dict[str, Any]],
    *,
    semgrep_ran: bool,
) -> None:
    py04_fault = next(item for item in faults if item["id"] == "PY-04")
    py04 = assert_fault_caught(payload, sample, py04_fault)
    assert py04["line"] == located_line(sample, py04_fault)
    assert py04["severity"] == "fix_now"
    assert "bandit/B608" in py04["sources"]
    if semgrep_ran:
        assert py04["rule"] == "semgrep/vibecheck-sql-string-building"
        assert "semgrep/vibecheck-sql-string-building" in py04["sources"]
        assert py04["confidence"] == "high"
    else:
        assert py04["rule"] == "bandit/B608"
        assert py04["confidence"] == "possible"
    assert py04["snippet"]
    assert_secrets_absent("PY-04 snippet", py04["snippet"])

    py12_fault = next(item for item in faults if item["id"] == "PY-12")
    py12 = assert_fault_caught(payload, sample, py12_fault)
    assert py12["line"] == located_line(sample, py12_fault)
    assert py12["severity"] == "fix_now"
    assert py12["confidence"] == "high"
    assert "bandit/B501" in py12["sources"]
    if semgrep_ran:
        assert py12["rule"] == "semgrep/vibecheck-py-verify-false"
        assert "semgrep/vibecheck-py-verify-false" in py12["sources"]
    else:
        assert py12["rule"] == "bandit/B501"
    assert py12["snippet"]
    assert_secrets_absent("PY-12 snippet", py12["snippet"])


@pytest.mark.scanner
def test_python_buggy_sample_offline_scan(tmp_path: Path) -> None:
    require_tool("ruff", impact="faults PY-10, PY-11 not verified")
    require_tool("bandit", impact="faults PY-02, PY-04, PY-05, PY-12 not verified")
    require_tool("gitleaks", impact="faults PY-01 not verified")

    sample = copy_sample("python-buggy", tmp_path)
    before_digest = tree_digest(sample)
    out_dir = tmp_path / "out-offline"
    assert not out_dir.exists()

    result = run_cli(
        [
            "scan",
            str(sample),
            "--no-ai",
            "--json",
            "--offline",
            "--output",
            str(out_dir),
        ]
    )

    assert result.returncode == 0, result.stderr
    stdout = result.stdout
    stderr = result.stderr
    payload, json_raw = _load_report(out_dir)
    checks = _assert_schema_and_order(payload)

    assert payload["scanned_folder"] == "python-buggy"
    assert str(sample) not in json_raw
    assert str(tmp_path) not in json_raw
    assert payload["modes"].get("offline") is True
    assert payload["modes"].get("no_ai") is True
    assert payload["summary"]["complete"] is False
    assert payload["summary"]["checks"]["skipped"] >= 1

    assert checks["ruff"]["status"] == "ran"
    assert checks["bandit"]["status"] == "ran"
    assert checks["gitleaks"]["status"] == "ran"
    assert checks["ruff"].get("version")
    assert checks["bandit"].get("version")
    assert checks["gitleaks"].get("version")
    semgrep_ran = _assert_semgrep_outcome(checks)
    assert checks["pip-audit"]["status"] == "skipped"
    assert checks["pip-audit"]["reason_code"] == "offline"
    assert "offline" in checks["pip-audit"]["reason"].lower()
    assert checks["eslint"]["status"] == "not_applicable"
    assert checks["npm-audit"]["status"] == "not_applicable"
    for index in range(1, 10):
        own = checks[f"own/C{index}"]
        assert own["status"] == "skipped"
        assert own["reason_code"] == "not_implemented_yet"

    assert not any(finding["rule"].startswith("pip-audit/") for finding in payload["findings"])

    manifest = load_expected("python-buggy")
    offline_faults = phase_faults(manifest, 2, offline=True)
    fault_ids = {fault["id"] for fault in offline_faults}
    assert {"PY-02", "PY-04", "PY-05", "PY-10", "PY-11", "PY-12"} <= fault_ids
    assert "PY-06" not in fault_ids
    _assert_phase_faults(payload, sample, offline_faults)

    py02 = next(fault for fault in offline_faults if fault["id"] == "PY-02")
    py02_finding = assert_fault_caught(payload, sample, py02)
    assert py02_finding["rule"] == "bandit/B105"
    assert py02_finding["confidence"] == "possible"
    snippet = py02_finding["snippet"]
    assert snippet, "B105 finding should have a masked source snippet"
    assert FAKE_DB_PASSWORD not in snippet
    assert "[REDACTED]" in snippet or "*" in snippet

    phase3_faults = phase_faults(manifest, 3, offline=True)
    phase3_ids = {fault["id"] for fault in phase3_faults}
    assert {"PY-01", "PY-04", "PY-12"} <= phase3_ids
    _assert_phase_faults(payload, sample, phase3_faults)
    _assert_py01_finding(payload, sample, phase3_faults)
    _assert_py04_and_py12_findings(payload, sample, phase3_faults, semgrep_ran=semgrep_ran)

    _assert_no_secret_leaks(stdout, stderr, out_dir, json_raw)
    assert FAKE_AWS_KEY not in stdout + stderr + json_raw
    _assert_honest_terminal(stdout)
    assert "pip-audit" in stdout
    assert "offline" in stdout.lower()
    _assert_folder_unchanged(sample, before_digest)


@pytest.mark.scanner
@pytest.mark.network
def test_python_buggy_sample_online_scan(tmp_path: Path) -> None:
    require_tool("ruff", impact="faults PY-10, PY-11 not verified")
    require_tool("bandit", impact="faults PY-02, PY-04, PY-05, PY-12 not verified")
    require_tool("pip-audit", impact="fault PY-06 not verified")
    require_tool("gitleaks", impact="faults PY-01 not verified")
    require_network("python-buggy online scan with pip-audit")

    sample = copy_sample("python-buggy", tmp_path)
    before_digest = tree_digest(sample)
    out_dir = tmp_path / "out-online"

    result = run_cli(
        [
            "scan",
            str(sample),
            "--no-ai",
            "--json",
            "--output",
            str(out_dir),
        ]
    )

    assert result.returncode == 0, result.stderr
    stdout = result.stdout
    stderr = result.stderr
    payload, json_raw = _load_report(out_dir)
    checks = _assert_schema_and_order(payload)

    assert payload["scanned_folder"] == "python-buggy"
    assert str(sample) not in json_raw
    assert str(tmp_path) not in json_raw
    assert payload["modes"].get("offline") is False
    assert payload["modes"].get("no_ai") is True
    assert payload["summary"]["complete"] is False
    assert payload["summary"]["checks"]["skipped"] >= 1

    for tool in ("ruff", "bandit", "pip-audit", "gitleaks"):
        assert checks[tool]["status"] == "ran", checks[tool]
        assert checks[tool].get("version"), checks[tool]
    semgrep_ran = _assert_semgrep_outcome(checks)
    assert checks["eslint"]["status"] == "not_applicable"
    assert checks["npm-audit"]["status"] == "not_applicable"
    for index in range(1, 10):
        assert checks[f"own/C{index}"]["status"] == "skipped"

    manifest = load_expected("python-buggy")
    online_faults = phase_faults(manifest, 2, offline=False)
    fault_ids = {fault["id"] for fault in online_faults}
    assert {
        "PY-02",
        "PY-04",
        "PY-05",
        "PY-06",
        "PY-10",
        "PY-11",
        "PY-12",
    } <= fault_ids
    _assert_phase_faults(payload, sample, online_faults)

    py02 = next(fault for fault in online_faults if fault["id"] == "PY-02")
    py02_finding = assert_fault_caught(payload, sample, py02)
    assert py02_finding["rule"] == "bandit/B105"
    assert py02_finding["confidence"] == "possible"
    snippet = py02_finding["snippet"]
    assert snippet
    assert FAKE_DB_PASSWORD not in snippet
    assert "[REDACTED]" in snippet or "*" in snippet

    py06 = next(fault for fault in online_faults if fault["id"] == "PY-06")
    expected_line = located_line(sample, py06)
    pip_findings = [
        finding
        for finding in payload["findings"]
        if finding["rule"] == "pip-audit/vulnerable-dependency"
    ]
    assert pip_findings, "pip-audit did not report the vulnerable requests pin"
    requests_finding = None
    for finding in pip_findings:
        combined = " ".join(
            str(finding.get(key, ""))
            for key in ("title", "plain_explanation", "what_could_happen", "snippet")
        )
        if "requests" in combined and "2.19.0" in combined:
            requests_finding = finding
            break
    assert requests_finding is not None, pip_findings
    assert requests_finding["file"] == "requirements.txt"
    assert requests_finding["line"] == expected_line
    assert requests_finding["severity"] == "fix_soon"
    assert requests_finding["confidence"] == "high"

    phase3_faults = phase_faults(manifest, 3, offline=False)
    phase3_ids = {fault["id"] for fault in phase3_faults}
    assert {"PY-01", "PY-04", "PY-12"} <= phase3_ids
    _assert_phase_faults(payload, sample, phase3_faults)
    _assert_py01_finding(payload, sample, phase3_faults)
    _assert_py04_and_py12_findings(payload, sample, phase3_faults, semgrep_ran=semgrep_ran)

    _assert_no_secret_leaks(stdout, stderr, out_dir, json_raw, ALL_FAKE_SECRETS)
    _assert_honest_terminal(stdout)
    _assert_folder_unchanged(sample, before_digest)


@pytest.mark.scanner
def test_python_buggy_sample_semgrep_live(tmp_path: Path) -> None:
    require_tool("semgrep", impact="Semgrep live rules PY-04/PY-12 not verified")
    require_tool("bandit", impact="Bandit+Semgrep merge not verified")

    sample = copy_sample("python-buggy", tmp_path)
    before_digest = tree_digest(sample)
    out_dir = tmp_path / "out-semgrep-live"

    result = run_cli(
        [
            "scan",
            str(sample),
            "--no-ai",
            "--offline",
            "--json",
            "--output",
            str(out_dir),
        ]
    )

    assert result.returncode == 0, result.stderr
    stdout = result.stdout
    stderr = result.stderr
    payload, json_raw = _load_report(out_dir)
    checks = _assert_schema_and_order(payload)

    assert payload["scanned_folder"] == "python-buggy"
    assert str(sample) not in json_raw
    assert str(tmp_path) not in json_raw
    assert payload["modes"].get("offline") is True
    assert payload["modes"].get("no_ai") is True
    assert payload["summary"]["complete"] is False
    assert checks["semgrep"]["status"] == "ran"
    assert checks["semgrep"].get("version")
    assert checks["bandit"]["status"] == "ran"
    assert checks["bandit"].get("version")
    assert checks["pip-audit"]["status"] == "skipped"
    assert checks["pip-audit"]["reason_code"] == "offline"
    _assert_gitleaks_outcome(checks)
    for index in range(1, 10):
        assert checks[f"own/C{index}"]["status"] == "skipped"

    manifest = load_expected("python-buggy")
    phase3_faults = phase_faults(manifest, 3, offline=True)
    phase3_ids = {fault["id"] for fault in phase3_faults}
    assert {"PY-04", "PY-12"} <= phase3_ids
    _assert_py04_and_py12_findings(payload, sample, phase3_faults, semgrep_ran=True)

    _assert_no_secret_leaks(stdout, stderr, out_dir, json_raw)
    assert FAKE_AWS_KEY not in stdout + stderr + json_raw
    _assert_honest_terminal(stdout)
    _assert_folder_unchanged(sample, before_digest)
