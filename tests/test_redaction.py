"""Tests for the universal secret redaction layer."""

from __future__ import annotations

from pathlib import Path

from vibecheck.models import Confidence, Finding, FindingCategory, Severity
from vibecheck.redaction import (
    MASK_STARS,
    REDACTED,
    is_sensitive_key,
    mask_secret,
    redact_finding,
    redact_findings,
    redact_payload,
    redact_text,
    redacted_keys,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "core"


def _token(*parts: str) -> str:
    return "".join(parts)


# Built from fragments at runtime so no committed file contains a literal
# credential-shaped string.
TOKENS = {
    "AWS": _token("AKIA", "1234567890", "B3VCAB"),
    "OPENAI": _token("sk-", "proj-", "9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c"),
    "ANTHROPIC": _token("sk-", "ant-api03-", "abcdefghijklmnopqrstuvwxyz0123456789"),
    "STRIPE": _token("sk_", "live_", "51Habcdefghijklmnopqrstuvwxyz"),
    "GITHUB": _token("ghp_", "abcdefghijklmnopqrstuvwxyz0123456789"),
    "PEM_BODY": _token("MIIEowIBAAKCAQEA", "fakefakefakefakefakefake"),
    "PEM_BLOCK": (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        + _token("MIIEowIBAAKCAQEA", "fakefakefakefakefakefake")
        + "\n-----END RSA PRIVATE KEY-----"
    ),
    "JWT": _token(
        "eyJhbGciOiJIUzI1NiJ9",
        ".",
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
        ".",
        "abcdefghijklmnopqrstuvwxyz",
    ),
    "DB_PASSWORD": _token("super", "secretpw"),
    "QUERY_SECRET": _token("query", "secret123"),
    "ASSIGNMENT_SECRET": _token("assignment", "secret123"),
}

RAW_TOKENS = tuple(value for key, value in TOKENS.items() if key != "PEM_BLOCK") + (
    TOKENS["PEM_BODY"],
)


def fixture_text() -> str:
    template = (FIXTURES / "secrets.txt").read_text(encoding="utf-8")
    for name, value in TOKENS.items():
        template = template.replace("{{" + name + "}}", value)
    return template


def test_mask_secret_hides_short_values_completely():
    assert mask_secret("") == ""
    assert mask_secret("abc") == "********"
    assert mask_secret("abcd") == "********"
    assert mask_secret("short") == "sh********rt"


def test_mask_secret_uses_fixed_width_masks():
    assert mask_secret("abcde") == "ab********de"
    assert mask_secret("abcdefghijk") == "ab********jk"
    assert mask_secret(_token("AKIA", "1234567890B3VC")) == _token(
        "AKIA", MASK_STARS, "B3VC"
    )
    assert MASK_STARS == "************"


def test_mask_secret_is_idempotent_and_ignores_surrounding_space():
    key = _token("AKIA", "1234567890B3VC")
    assert mask_secret("  " + key + "  ") == _token("AKIA", MASK_STARS, "B3VC")
    assert mask_secret(mask_secret(key)) == mask_secret(key)
    assert mask_secret(mask_secret("abcde")) == mask_secret("abcde")


def test_every_raw_fixture_token_is_absent_after_redaction():
    redacted = redact_text(fixture_text())

    for token in RAW_TOKENS:
        assert token not in redacted, f"raw token leaked: {token}"


def test_redaction_is_idempotent():
    once = redact_text(fixture_text())
    twice = redact_text(once)

    assert twice == once


def test_provider_tokens_are_masked_with_recognisable_fragments():
    redacted = redact_text("key " + TOKENS["AWS"] + " here")

    assert TOKENS["AWS"] not in redacted
    assert redacted.startswith("key AKIA" + MASK_STARS)
    assert redacted.endswith("VCAB here")


def test_pem_private_key_block_is_redacted():
    source = (
        "-----BEGIN PRIVATE KEY-----\n" + TOKENS["PEM_BODY"] + "\n-----END PRIVATE KEY-----"
    )
    redacted = redact_text(source)

    assert TOKENS["PEM_BODY"] not in redacted
    assert REDACTED in redacted


def test_bearer_header_keeps_the_scheme_but_masks_the_token():
    redacted = redact_text("Authorization: Bearer " + TOKENS["JWT"])

    assert TOKENS["JWT"] not in redacted
    assert redacted.startswith("Authorization: Bearer ")


def test_credential_url_masks_only_the_password():
    redacted = redact_text(
        "postgres://admin:" + TOKENS["DB_PASSWORD"] + "@db.example.com:5432/app"
    )

    assert TOKENS["DB_PASSWORD"] not in redacted
    assert "postgres://admin:" in redacted
    assert "@db.example.com" in redacted


def test_url_query_credentials_are_masked():
    redacted = redact_text(
        "https://api.example.com/v1?token=" + TOKENS["QUERY_SECRET"] + "&page=2"
    )

    assert TOKENS["QUERY_SECRET"] not in redacted
    assert "page=2" in redacted


def test_quoted_assignment_value_is_masked():
    redacted = redact_text('API_KEY = "' + TOKENS["ASSIGNMENT_SECRET"] + '"')

    assert TOKENS["ASSIGNMENT_SECRET"] not in redacted
    assert "API_KEY" in redacted


def test_environment_lookup_is_not_mistaken_for_a_secret():
    text = 'API_KEY = os.environ["API_KEY"]'
    assert redact_text(text) == text


def test_is_sensitive_key_matches_secret_like_names_only():
    assert is_sensitive_key("api_key") is True
    assert is_sensitive_key("API_KEY") is True
    assert is_sensitive_key("clientSecret") is True
    assert is_sensitive_key("authorization") is True
    assert is_sensitive_key("safe") is False
    assert is_sensitive_key("monkey") is False


def test_redact_payload_redacts_sensitive_mappings_and_nested_strings():
    payload = {
        "api_key": "secret",
        "safe": 1,
        "nested": {"password": _token("hunter2", "hunter2"), "note": "Bearer " + "abcdefghijklmnop"},
        "items": [TOKENS["AWS"]],
    }

    cleaned = redact_payload(payload)

    assert cleaned["api_key"] == mask_secret("secret")
    assert cleaned["safe"] == 1
    assert "hunter2hunter2" not in str(cleaned)
    assert TOKENS["AWS"] not in str(cleaned)


def test_redacted_keys_returns_sorted_dotted_paths():
    payload = {"api_key": "secret", "safe": 1, "nested": {"password": "x1234567890"}}

    assert redacted_keys(payload) == ("api_key", "nested.password")


def test_redact_finding_masks_every_text_field():
    raw = TOKENS["AWS"]
    finding = Finding(
        tool="vibecheck",
        rule="hardcoded-secret",
        canonical_rule_id="vibecheck.secrets.hardcoded",
        title=f"Secret {raw}",
        severity=Severity.FIX_NOW,
        confidence=Confidence.HIGH,
        category=FindingCategory.SECRETS,
        file="config.py",
        line=1,
        snippet=f'KEY = "{raw}"',
        plain_explanation=f"The value {raw} is in code.",
        what_could_happen=f"Anyone can use {raw}.",
        fix_prompt=f"Rotate {raw} and use an environment variable.",
    )

    redacted = redact_finding(finding)

    for value in (
        redacted.title,
        redacted.snippet,
        redacted.plain_explanation,
        redacted.what_could_happen,
        redacted.fix_prompt,
    ):
        assert raw not in value
    assert redacted.fingerprint != finding.fingerprint
    assert redacted.id == "vc_" + redacted.fingerprint[:16]


def test_redact_findings_returns_a_list():
    finding = Finding(tool="ruff", rule="E722", file="app.py", line=3)
    assert redact_findings([finding]) == [finding]


def test_exception_text_is_redacted():
    error = RuntimeError("request failed for " + TOKENS["AWS"])
    cleaned = redact_payload({"error": error})

    assert TOKENS["AWS"] not in str(cleaned)


def test_masking_shim_uses_the_same_redactor():
    from vibecheck.masking import mask_quoted_secrets
    from vibecheck.masking import mask_secret as shim_mask

    key = _token("AKIA", "1234567890B3VC")
    assert shim_mask(key) == mask_secret(key)
    message = (
        "Possible hardcoded password: '"
        + _token("wJalrXUtnFEMI", "/K7MDENG/bPxRfiCYEXAMPLEKEY")
        + "'"
    )
    masked = mask_quoted_secrets(message)

    assert "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" not in masked
    assert masked.startswith("Possible hardcoded password: 'wJal")


def test_redact_finding_redacts_file_symbol_and_identity_text():
    raw = TOKENS["AWS"]
    finding = Finding(
        tool="vibecheck",
        rule="hardcoded-secret",
        canonical_rule_id="vibecheck.secrets.hardcoded",
        title="Hardcoded secret",
        severity=Severity.FIX_NOW,
        confidence=Confidence.HIGH,
        category=FindingCategory.SECRETS,
        file=f"src/{raw}.py",
        line=1,
        symbol=raw,
        snippet=f'KEY = "{raw}"',
        plain_explanation="A credential is written in the code.",
        what_could_happen="Anyone can use it.",
        fix_prompt="Use an environment variable.",
    )

    redacted = redact_finding(finding)

    assert raw not in (redacted.file or "")
    assert raw not in (redacted.symbol or "")
    assert redacted.id == "vc_" + redacted.fingerprint[:16]


def test_redacted_fingerprint_never_hashes_the_raw_secret():
    import dataclasses

    raw = TOKENS["AWS"]
    raw_finding = Finding(
        tool="bandit",
        rule="B105",
        canonical_rule_id="vibecheck.secrets.hardcoded",
        file="app.py",
        line=1,
        snippet=f'KEY = "{raw}"',
    )

    redacted = redact_finding(raw_finding)
    masked_equivalent = dataclasses.replace(
        raw_finding, snippet=redacted.snippet, fingerprint="", id=""
    )

    assert redacted.fingerprint == masked_equivalent.fingerprint
    assert redacted.fingerprint != raw_finding.fingerprint
