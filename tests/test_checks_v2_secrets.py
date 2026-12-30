from pathlib import Path

from vibecheck.checks import build_check_context
from vibecheck.checks.client_secret_exposure import (
    CHECKS,
    RULE_METADATA,
    ClientSecretExposureCheck,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "checks_v2" / "secrets"


def _findings(path: Path):
    context = build_check_context(path)
    return ClientSecretExposureCheck().run(context)


def test_all_six_public_prefixes_with_secret_names_trigger():
    findings = _findings(FIXTURES / "positive" / "public-env.js")

    assert len(findings) == 6
    assert {finding.canonical_rule_id for finding in findings} == {
        "vibecheck.secrets.client-exposure"
    }
    assert {finding.line for finding in findings} == {1, 2, 3, 4, 5, 6}


def test_client_component_service_role_and_public_stripe_secret_are_reported():
    findings = _findings(FIXTURES / "positive" / "client-supabase.tsx")

    assert len(findings) == 2
    assert all(
        finding.canonical_rule_id == "vibecheck.secrets.client-exposure"
        for finding in findings
    )
    assert {finding.symbol for finding in findings} == {
        "NEXT_PUBLIC_STRIPE_SECRET",
        "SUPABASE_SERVICE_ROLE_KEY",
    }


def test_literal_provider_key_snippet_uses_the_fixed_mask(tmp_path):
    raw = "sk_" + "live_" + "1234567890abcdefghijklmnop"
    target = tmp_path / "src" / "components" / "Payment.tsx"
    target.parent.mkdir(parents=True)
    target.write_text(f'"use client";\nconst key = "{raw}";\n', encoding="utf-8")

    findings = _findings(target)

    assert len(findings) == 1
    assert raw not in findings[0].snippet
    assert "sk_l************mnop" in findings[0].snippet


def test_server_only_env_and_non_secret_public_name_are_clean():
    assert _findings(FIXTURES / "negative") == []
    assert _findings(FIXTURES / "adversarial" / "safe-public.js") == []


def test_concatenated_secret_and_comments_are_not_flagged():
    assert _findings(FIXTURES / "adversarial") == []


def test_check_exports_discoverable_protocol_and_metadata():
    assert len(CHECKS) == 1
    assert CHECKS[0].name == "client-secret-exposure"
    assert CHECKS[0].rule_ids == ("vibecheck.secrets.client-exposure",)
    assert {rule.id for rule in RULE_METADATA} == {
        "vibecheck.secrets.client-exposure"
    }


def test_pages_api_route_is_server_only_not_client_exposure(tmp_path):
    route = tmp_path / "pages" / "api" / "pay.ts"
    route.parent.mkdir(parents=True)
    route.write_text(
        "export default function handler(req, res) {\n"
        "  const key = process.env.STRIPE_SECRET_KEY;\n"
        "  res.json({ ok: true });\n"
        "}\n",
        encoding="utf-8",
    )

    assert _findings(tmp_path) == []
