"""Tests for the gitleaks runner and secret masking."""

from __future__ import annotations

import json

from vibecheck.masking import mask_secret
from vibecheck.models import ScannerState
from vibecheck.runners.gitleaks import GitleaksRunner, _parse_gitleaks_output

# A long fake value in no provider's format, so repository secret scanning
# has nothing to treat as a live credential.
RAW_SECRET = "vibecheck-fake-secret-0000111122223333444455556666"

LEAK_JSON = json.dumps(
    [
        {
            "RuleID": "generic-api-key",
            "Description": "Found a generic API key.",
            "StartLine": 5,
            "EndLine": 5,
            "Match": RAW_SECRET,
            "Secret": RAW_SECRET,
            "File": "/project/config.py",
            "Fingerprint": "/project/config.py:generic-api-key:5",
        }
    ]
)


def test_mask_hides_short_values_completely():
    assert mask_secret("abc123") == "ab********23"
    assert mask_secret("") == ""


def test_mask_keeps_only_the_ends_of_a_long_value():
    masked = mask_secret(RAW_SECRET)

    assert masked.startswith("vibe")
    assert masked.endswith("6666")
    assert RAW_SECRET not in masked
    assert len(masked) == 20


def test_parser_reports_the_secret_but_never_in_full():
    findings = _parse_gitleaks_output("/project", LEAK_JSON)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.tool == "gitleaks"
    assert finding.severity.value == "fix_now"
    assert finding.file == "config.py"
    assert finding.line == 5

    for field in (
        finding.title,
        finding.snippet,
        finding.plain_explanation,
        finding.what_could_happen,
        finding.fix_prompt,
        finding.rule,
        finding.id,
    ):
        assert RAW_SECRET not in field, f"raw secret leaked into {field!r}"


def test_duplicate_fingerprints_collapse():
    findings = _parse_gitleaks_output("/project", json.dumps(json.loads(LEAK_JSON) * 2))

    assert len(findings) == 1


def test_empty_report_is_an_error_not_a_clean_result(tmp_path):
    import pytest

    with pytest.raises(ValueError):
        _parse_gitleaks_output(tmp_path, "")


def test_missing_binary_returns_missing_status(tmp_path):
    result = GitleaksRunner(binary="vibecheck-gitleaks-that-does-not-exist").run_with_status(tmp_path)

    assert result.status is ScannerState.MISSING
    assert result.findings == ()


def test_bandit_messages_have_their_quoted_secret_masked():
    from vibecheck.masking import mask_quoted_secrets

    message = "Possible hardcoded password: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'"
    masked = mask_quoted_secrets(message)

    assert "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" not in masked
    assert masked.startswith("Possible hardcoded password: 'wJal")


def test_parser_rejects_a_path_outside_the_target():
    import pytest

    payload = json.dumps(
        [
            {
                "RuleID": "generic-api-key",
                "Description": "Found a generic API key.",
                "StartLine": 1,
                "File": "/etc/passwd",
                "Secret": RAW_SECRET,
            }
        ]
    )

    with pytest.raises(ValueError):
        _parse_gitleaks_output("/project", payload)
