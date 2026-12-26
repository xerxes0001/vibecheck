"""Live end-to-end tests for the clean Python sample (zero findings expected)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from tests.helpers import (
    assert_no_unqualified_clean_claim,
    copy_sample,
    require_network,
    require_tool,
    run_cli,
    tool_available,
    tree_digest,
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


def _load_report(out_dir: Path) -> tuple[dict[str, Any], str]:
    json_path = out_dir / "findings.json"
    assert json_path.is_file(), "findings.json was not written"
    raw = json_path.read_text(encoding="utf-8")
    return json.loads(raw), raw


def _checks_by_tool(payload: dict[str, Any]) -> dict[str, dict[str, Any]]:
    checks = payload["checks"]
    assert [check["tool"] for check in checks[:7]] == SCANNER_ORDER
    own_checks = checks[7:]
    assert [check["tool"] for check in own_checks] == [f"own/C{i}" for i in range(1, 10)]
    assert all(check["kind"] == "check" for check in own_checks)
    return {check["tool"]: check for check in checks}


def _assert_semgrep_outcome(checks: dict[str, dict[str, Any]]) -> None:
    if tool_available("semgrep"):
        assert checks["semgrep"]["status"] == "ran"
        assert checks["semgrep"].get("version")
    else:
        assert checks["semgrep"]["status"] == "skipped"
        assert checks["semgrep"]["reason_code"] == "tool_missing"
        assert checks["semgrep"]["reason"]


def _assert_zero_findings_incomplete(payload: dict[str, Any], sample: Path, tmp_path: Path) -> None:
    assert payload["scanned_folder"] == "clean"
    assert payload["findings"] == []
    assert payload["summary"]["total"] == 0
    assert payload["summary"]["fix_now"] == 0
    assert payload["summary"]["fix_soon"] == 0
    assert payload["summary"]["minor"] == 0
    assert payload["summary"]["possible"] == 0
    assert payload["summary"]["complete"] is False
    assert payload["summary"]["checks"]["skipped"] >= 1
    assert payload["summary"]["checks"]["not_run"] == (
        payload["summary"]["checks"]["skipped"] + payload["summary"]["checks"]["failed"]
    )
    for check in payload["checks"]:
        assert check["findings"] == [], check["tool"]
    raw = json.dumps(payload)
    assert str(sample) not in raw
    assert str(tmp_path) not in raw


def _assert_incomplete_terminal(stdout: str) -> None:
    assert_no_unqualified_clean_claim(stdout, incomplete=True)
    assert re.search(r"\b\d+\s+checks?\s+did not run\b", stdout), stdout
    assert "static checks only" in stdout.lower()
    assert "cannot prove" in stdout.lower()
    assert "all clean" not in stdout.lower()
    # Any zero-finding wording must be qualified by the checks that ran.
    lowered = stdout.lower()
    for match in re.finditer(r"no problems|did not report any issues", lowered):
        sentence_start = max(
            lowered.rfind(".", 0, match.start()),
            lowered.rfind("\n", 0, match.start()),
        )
        sentence_end = lowered.find(".", match.end())
        if sentence_end == -1:
            sentence_end = lowered.find("\n", match.end())
        sentence = lowered[sentence_start + 1 : sentence_end if sentence_end != -1 else None]
        assert "checks that ran" in sentence, sentence


@pytest.mark.scanner
def test_clean_sample_offline_scan_has_zero_findings_and_honest_skips(tmp_path: Path) -> None:
    require_tool("ruff", impact="clean sample Ruff check not verified")
    require_tool("bandit", impact="clean sample Bandit check not verified")
    require_tool("gitleaks", impact="clean sample Gitleaks check not verified")

    sample = copy_sample("clean", tmp_path)
    before_digest = tree_digest(sample)
    out_dir = tmp_path / "clean-offline-out"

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
    payload, raw = _load_report(out_dir)
    checks = _checks_by_tool(payload)

    _assert_zero_findings_incomplete(payload, sample, tmp_path)
    assert out_dir.resolve().parent == tmp_path.resolve()
    assert payload["modes"].get("offline") is True
    assert payload["modes"].get("no_ai") is True

    assert checks["ruff"]["status"] == "ran"
    assert checks["bandit"]["status"] == "ran"
    assert checks["gitleaks"]["status"] == "ran"
    assert checks["gitleaks"].get("version")
    _assert_semgrep_outcome(checks)
    assert checks["pip-audit"]["status"] == "skipped"
    assert checks["pip-audit"]["reason_code"] == "offline"
    assert "offline" in checks["pip-audit"]["reason"].lower()
    assert checks["eslint"]["status"] == "not_applicable"
    assert checks["eslint"]["reason_code"] == "no_javascript"
    assert checks["npm-audit"]["status"] == "not_applicable"
    assert checks["npm-audit"]["reason_code"] == "no_javascript"
    for index in range(1, 10):
        assert checks[f"own/C{index}"]["status"] == "skipped"

    assert "pip-audit" in result.stdout
    assert "offline" in result.stdout.lower()
    _assert_incomplete_terminal(result.stdout)
    assert str(sample) not in raw
    assert tree_digest(sample) == before_digest
    assert not (sample / ".env").exists()


@pytest.mark.scanner
@pytest.mark.network
def test_clean_sample_online_scan_runs_python_checks_with_zero_findings(tmp_path: Path) -> None:
    require_tool("ruff", impact="clean sample Ruff check not verified")
    require_tool("bandit", impact="clean sample Bandit check not verified")
    require_tool("pip-audit", impact="clean sample pip-audit check not verified")
    require_tool("gitleaks", impact="clean sample Gitleaks check not verified")
    require_network("clean sample online pip-audit scan")

    sample = copy_sample("clean", tmp_path)
    before_digest = tree_digest(sample)
    out_dir = tmp_path / "clean-online-out"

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
    payload, raw = _load_report(out_dir)
    checks = _checks_by_tool(payload)

    _assert_zero_findings_incomplete(payload, sample, tmp_path)
    assert out_dir.resolve().parent == tmp_path.resolve()
    assert payload["modes"].get("offline") is False

    for tool in ("ruff", "bandit", "pip-audit", "gitleaks"):
        assert checks[tool]["status"] == "ran", checks[tool]
        assert checks[tool].get("version"), checks[tool]
    _assert_semgrep_outcome(checks)
    assert checks["eslint"]["status"] == "not_applicable"
    assert checks["npm-audit"]["status"] == "not_applicable"
    for index in range(1, 10):
        assert checks[f"own/C{index}"]["status"] == "skipped"

    _assert_incomplete_terminal(result.stdout)
    assert str(sample) not in raw
    assert tree_digest(sample) == before_digest
    assert not (sample / ".env").exists()
