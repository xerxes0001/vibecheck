"""Tests for the bundled ESLint runner."""

from __future__ import annotations

import json

from vibecheck.runners.eslint import EslintRunner, _parse_eslint_output

ESLINT_JSON = json.dumps(
    [
        {
            "filePath": "/project/app.js",
            "messages": [
                {
                    "ruleId": "no-eval",
                    "severity": 2,
                    "message": "`eval` can be harmful.",
                    "line": 3,
                    "column": 18,
                },
                {
                    "ruleId": "eqeqeq",
                    "severity": 1,
                    "message": "Expected '===' and instead saw '=='.",
                    "line": 8,
                    "column": 13,
                },
                {
                    "ruleId": "no-unused-vars",
                    "severity": 2,
                    "message": "'unused' is assigned a value but never used.",
                    "line": 21,
                    "column": 9,
                },
            ],
            "errorCount": 2,
            "warningCount": 1,
        }
    ]
)


def test_parser_maps_rules_to_severity_and_location():
    findings = _parse_eslint_output("/project", ESLINT_JSON)

    assert len(findings) == 3
    by_rule = {finding.rule: finding for finding in findings}

    assert by_rule["no-eval"].severity.value == "high"
    assert by_rule["no-eval"].file == "app.js"
    assert by_rule["no-eval"].line == 3
    assert by_rule["no-eval"].tool == "eslint"
    assert by_rule["eqeqeq"].severity.value == "low"
    assert "==" in by_rule["eqeqeq"].plain_explanation


def test_parser_keeps_a_plain_explanation_for_every_rule():
    for finding in _parse_eslint_output("/project", ESLINT_JSON):
        assert finding.plain_explanation
        assert finding.what_could_happen
        assert finding.fix_prompt


def test_empty_output_is_an_error_not_a_clean_result(tmp_path):
    import pytest

    with pytest.raises(ValueError):
        _parse_eslint_output(tmp_path, "")


def test_folder_without_javascript_is_skipped(tmp_path):
    (tmp_path / "readme.md").write_text("nothing here", encoding="utf-8")

    result = EslintRunner().run_with_status(tmp_path)

    assert result.status == "skipped"
    assert result.findings == []


def test_missing_binary_returns_missing_status(tmp_path):
    (tmp_path / "app.js").write_text("const a = 1;\n", encoding="utf-8")

    result = EslintRunner(binary="vibecheck-eslint-that-does-not-exist").run_with_status(tmp_path)

    assert result.status == "missing"
