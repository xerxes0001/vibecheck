"""Tests for the bundled Semgrep runner."""

from __future__ import annotations

import json

import pytest

from vibecheck.models import ScannerState
from vibecheck.runners.semgrep import SemgrepRunner, _parse_semgrep_output, _short_rule

SEMGREP_JSON = json.dumps(
    {
        "results": [
            {
                "check_id": "src.vibecheck.rules.vibecheck.python.debug-true",
                "path": "/project/app.py",
                "start": {"line": 7, "col": 1},
                "extra": {"message": "Debug mode is switched on.", "severity": "WARNING"},
            },
            {
                "check_id": "src.vibecheck.rules.vibecheck.python.eval",
                "path": "/project/app.py",
                "start": {"line": 12, "col": 5},
                "extra": {"message": "eval() runs whatever text it is given as code.", "severity": "ERROR"},
            },
        ],
        "errors": [],
    }
)


def test_short_rule_strips_the_config_prefix():
    assert _short_rule("src.vibecheck.rules.vibecheck.python.eval") == "python.eval"
    assert _short_rule("custom-rule") == "custom-rule"


def test_parser_maps_severity_and_location():
    findings = _parse_semgrep_output("/project", SEMGREP_JSON)

    assert len(findings) == 2
    debug = next(item for item in findings if item.rule == "python.debug-true")
    assert debug.severity.value == "fix_soon"
    assert debug.file == "app.py"
    assert debug.line == 7

    unsafe_eval = next(item for item in findings if item.rule == "python.eval")
    assert unsafe_eval.severity.value == "fix_now"


def test_duplicate_results_collapse():
    payload = json.loads(SEMGREP_JSON)
    payload["results"] = payload["results"] * 2

    assert len(_parse_semgrep_output("/project", json.dumps(payload))) == 2


def test_missing_bundled_config_is_reported(tmp_path):
    from vibecheck.runners.base import resolve_binary

    if resolve_binary("semgrep") is None:
        pytest.skip("semgrep binary is not installed")
    runner = SemgrepRunner(config=tmp_path / "nope.yml")

    result = runner.run_with_status(tmp_path)

    assert result.status is ScannerState.FAILED


def test_missing_binary_returns_missing_status(tmp_path):
    result = SemgrepRunner(binary="vibecheck-semgrep-that-does-not-exist").run_with_status(tmp_path)

    assert result.status is ScannerState.MISSING
    assert result.findings == ()


def test_parser_rejects_a_path_outside_the_target():
    import pytest

    payload = json.dumps(
        {
            "results": [
                {
                    "check_id": "vibecheck.python.eval",
                    "path": "/etc/passwd",
                    "start": {"line": 1},
                    "extra": {"message": "eval", "severity": "ERROR"},
                }
            ]
        }
    )

    with pytest.raises(ValueError):
        _parse_semgrep_output("/project", payload)
