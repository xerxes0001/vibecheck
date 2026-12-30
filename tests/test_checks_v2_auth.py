from collections import Counter
from pathlib import Path

from vibecheck.checks import build_check_context
from vibecheck.checks.auth_session import (
    CHECKS,
    RULE_METADATA,
    AuthSessionCheck,
)
from vibecheck.models import FindingCategory

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "checks_v2" / "auth"


def _findings(path: Path):
    return AuthSessionCheck().run(build_check_context(path))


def test_python_mock_bypass_comparison_and_admin_fallback_are_masked():
    findings = _findings(FIXTURES / "positive" / "bypass.py")

    assert len(findings) == 2
    assert all(
        finding.canonical_rule_id == "vibecheck.auth.mock-bypass"
        for finding in findings
    )
    assert "dev-secret" not in "\n".join(finding.snippet for finding in findings)
    assert any("de********et" in finding.snippet for finding in findings)


def test_disabled_jwt_verification_and_none_algorithm_trigger():
    findings = _findings(FIXTURES / "positive" / "jwt.py")

    assert len(findings) == 2
    assert all(
        finding.canonical_rule_id == "vibecheck.auth.jwt-verification-disabled"
        for finding in findings
    )


def test_insecure_cookie_flags_are_combined_per_cookie_with_unique_fingerprints():
    python_findings = _findings(FIXTURES / "positive" / "cookies.py")
    js_findings = _findings(FIXTURES / "positive" / "cookies.js")

    assert len(python_findings) == 2
    assert len({finding.fingerprint for finding in python_findings}) == 2
    assert len(js_findings) == 3
    assert all(
        finding.canonical_rule_id == "vibecheck.auth.insecure-cookie"
        for finding in python_findings + js_findings
    )
    assert all(
        finding.category is FindingCategory.AUTH
        for finding in python_findings + js_findings
    )


def test_frontend_localhost_urls_trigger_but_backend_urls_do_not():
    frontend = _findings(FIXTURES / "positive" / "frontend")
    backend = _findings(FIXTURES / "negative" / "backend")

    assert len(frontend) == 2
    assert {finding.canonical_rule_id for finding in frontend} == {
        "vibecheck.auth.localhost-api-url"
    }
    assert backend == []


def test_all_positive_auth_fixtures_have_auth_categories():
    findings = _findings(FIXTURES / "positive")

    assert Counter(finding.category for finding in findings) == {
        FindingCategory.AUTH: 14
    }


def test_safe_and_comment_or_string_examples_are_clean():
    assert _findings(FIXTURES / "negative") == []
    assert _findings(FIXTURES / "adversarial") == []


def test_auth_check_declares_discoverable_metadata():
    assert len(CHECKS) == 1
    assert CHECKS[0].name == "auth-and-session-traps"
    assert set(CHECKS[0].rule_ids) == {
        "vibecheck.auth.mock-bypass",
        "vibecheck.auth.jwt-verification-disabled",
        "vibecheck.auth.insecure-cookie",
        "vibecheck.auth.localhost-api-url",
    }
    assert {rule.id for rule in RULE_METADATA} == set(CHECKS[0].rule_ids)


def test_frontend_file_target_uses_its_path_to_recognize_client_code(tmp_path):
    target = tmp_path / "src" / "components" / "api.ts"
    target.parent.mkdir(parents=True)
    target.write_text(
        'export const api = "http://localhost:8000";\n',
        encoding="utf-8",
    )

    findings = _findings(target)

    assert len(findings) == 1
    assert findings[0].canonical_rule_id == "vibecheck.auth.localhost-api-url"


def test_role_option_array_does_not_trigger_admin_fallback(tmp_path):
    (tmp_path / "roles.js").write_text(
        'const userRoles = [{ role: "admin" }, { role: "user" }];\n',
        encoding="utf-8",
    )

    assert _findings(tmp_path) == []


def test_two_json_cookie_objects_keep_distinct_lines_and_fingerprints(tmp_path):
    config = tmp_path / "config.json"
    config.write_text(
        "{\n"
        '  "main": {"cookie": {\n'
        '    "secure": false\n'
        "  }},\n"
        '  "admin": {"cookie": {\n'
        '    "secure": false\n'
        "  }}\n"
        "}\n",
        encoding="utf-8",
    )

    findings = _findings(tmp_path)

    assert len(findings) == 2
    assert {finding.line for finding in findings} == {3, 6}
    assert len({finding.fingerprint for finding in findings}) == 2
