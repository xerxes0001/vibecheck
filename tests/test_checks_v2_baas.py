from pathlib import Path

from vibecheck.checks import build_check_context
from vibecheck.checks.baas_misconfig import (
    CHECKS,
    RULE_METADATA,
    BaasMisconfigCheck,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "checks_v2" / "baas"


def _findings(path: Path):
    return BaasMisconfigCheck().run(build_check_context(path))


def test_positive_firebase_and_sql_policy_fixtures_produce_each_rule():
    findings = _findings(FIXTURES / "positive")

    rule_ids = {finding.canonical_rule_id for finding in findings}
    assert rule_ids == {
        "vibecheck.baas.open-rules",
        "vibecheck.baas.missing-rls",
        "vibecheck.baas.permissive-write-policy",
    }
    assert len(findings) == 6
    assert len({(finding.file, finding.line, finding.canonical_rule_id) for finding in findings}) == 6


def test_safe_authenticated_and_rls_fixtures_are_clean():
    assert _findings(FIXTURES / "negative") == []


def test_comments_and_quoted_sql_do_not_trigger():
    assert _findings(FIXTURES / "adversarial") == []


def test_baas_check_declares_discoverable_metadata():
    assert len(CHECKS) == 1
    assert CHECKS[0].name == "baas-misconfig"
    assert set(CHECKS[0].rule_ids) == {
        "vibecheck.baas.open-rules",
        "vibecheck.baas.missing-rls",
        "vibecheck.baas.permissive-write-policy",
    }
    assert {rule.id for rule in RULE_METADATA} == set(CHECKS[0].rule_ids)


def test_private_schema_rls_does_not_clear_public_table(tmp_path):
    (tmp_path / "migration.sql").write_text(
        "create table public.orders (id int);\n"
        "create table private.orders (id int);\n"
        "alter table private.orders enable row level security;\n",
        encoding="utf-8",
    )

    findings = _findings(tmp_path)

    assert len(findings) == 1
    assert findings[0].canonical_rule_id == "vibecheck.baas.missing-rls"
    assert findings[0].symbol == "public.orders"
