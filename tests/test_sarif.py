"""Tests for deterministic SARIF 2.1.0 export and strict report schemas."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path

from vibecheck.models import (
    DeployReadiness,
    DeployState,
    ScannerKind,
    ScannerState,
    ScannerStatus,
    ScanReport,
    ScanSummary,
    model_to_dict,
    scan_report_from_dict,
    verify_report_from_dict,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "mcp"
SCHEMAS = Path(__file__).resolve().parent.parent / "src" / "vibecheck" / "schemas"


def _token(*parts: str) -> str:
    return "".join(parts)


def _scan_report() -> ScanReport:
    payload = json.loads((FIXTURES / "scan-report.json").read_text(encoding="utf-8"))
    return scan_report_from_dict(payload)


def _verify_report():
    payload = json.loads((FIXTURES / "verify-report.json").read_text(encoding="utf-8"))
    return verify_report_from_dict(payload)


def _complete_scan_report() -> ScanReport:
    report = _scan_report()
    return dataclasses.replace(
        report,
        scanner_statuses=(
            ScannerStatus(
                name="ruff",
                kind=ScannerKind.EXTERNAL,
                status=ScannerState.RAN,
                duration_ms=5,
            ),
        ),
        summary=dataclasses.replace(report.summary, incomplete=False),
        readiness=dataclasses.replace(report.readiness, incomplete=False),
    )


def test_top_level_contract_and_sorted_rule_descriptors():
    from vibecheck import __version__
    from vibecheck.export.sarif import to_sarif

    sarif = to_sarif(_scan_report())

    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1

    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "vibecheck"
    assert driver["version"] == __version__
    assert driver["informationUri"]

    rule_ids = [rule["id"] for rule in driver["rules"]]
    assert rule_ids == sorted(rule_ids)
    assert rule_ids == [
        "vibecheck.auth.open-cors",
        "vibecheck.quality.placeholder",
        "vibecheck.secrets.hardcoded",
    ]
    for rule in driver["rules"]:
        assert rule["shortDescription"]["text"]
        assert rule["fullDescription"]["text"]
        assert rule["defaultConfiguration"]["level"] in {"error", "warning", "note"}

    results = run["results"]
    assert [item["ruleId"] for item in results] == [
        "vibecheck.secrets.hardcoded",
        "vibecheck.auth.open-cors",
        "vibecheck.quality.placeholder",
    ]
    for item in results:
        assert driver["rules"][item["ruleIndex"]]["id"] == item["ruleId"]


def test_severity_level_mapping_and_result_properties():
    from vibecheck.export.sarif import to_sarif

    sarif = to_sarif(_scan_report())
    results = sarif["runs"][0]["results"]

    levels = {item["ruleId"]: item["level"] for item in results}
    assert levels["vibecheck.secrets.hardcoded"] == "error"
    assert levels["vibecheck.auth.open-cors"] == "warning"
    assert levels["vibecheck.quality.placeholder"] == "note"

    secret = results[0]
    props = secret["properties"]
    assert props["sourceRule"] == "hardcoded-secret"
    assert props["severity"] == "fix_now"
    assert props["confidence"] == "high"
    assert props["category"] == "secrets"
    assert props["tool"] == "vibecheck"
    assert props["fixPrompt"] == "Load the value from an environment variable."
    assert props["findingId"] == "vc_0123456789abcdef"
    assert props["fingerprint"].startswith("0123456789abcdef")


def test_locations_are_relative_and_never_include_source_snippets():
    from vibecheck.export.sarif import to_sarif

    report = _scan_report()
    sarif = to_sarif(report)
    results = sarif["runs"][0]["results"]
    by_rule = {item["ruleId"]: item for item in results}

    secret_location = by_rule["vibecheck.secrets.hardcoded"]["locations"][0][
        "physicalLocation"
    ]
    assert secret_location["artifactLocation"] == {
        "uri": "src/config.py",
        "uriBaseId": "%SRCROOT%",
    }
    assert secret_location["region"] == {"startLine": 3, "endLine": 5}
    assert "snippet" not in secret_location["region"]

    cors_location = by_rule["vibecheck.auth.open-cors"]["locations"][0][
        "physicalLocation"
    ]
    assert cors_location["artifactLocation"]["uri"] == "api/server.js"
    assert cors_location["region"] == {"startLine": 10, "endLine": 10}

    minor = by_rule["vibecheck.quality.placeholder"]
    assert minor["locations"] == []

    serialized = json.dumps(sarif)
    assert "app.use(cors())" not in serialized
    assert "AKIA************B3VC" not in serialized


def test_location_defaults_and_end_line_guards():
    from vibecheck.export.sarif import to_sarif

    report = _scan_report()
    finding = report.findings[0]
    without_end = dataclasses.replace(finding, line=1, end_line=None)
    without_line = dataclasses.replace(finding, line=None, end_line=None)
    custom = dataclasses.replace(report, findings=(without_end, without_line))

    results = to_sarif(custom)["runs"][0]["results"]
    first_region = results[0]["locations"][0]["physicalLocation"]["region"]
    assert first_region == {"startLine": 1}

    second_region = results[1]["locations"][0]["physicalLocation"]["region"]
    assert second_region == {"startLine": 1}


def test_absolute_target_path_is_not_leaked():
    from vibecheck.export.sarif import to_sarif

    report = _scan_report()
    absolute_target = "/tmp/a-very-specific-project-root"
    finding = dataclasses.replace(report.findings[0], file="/tmp/a-very-specific-project-root/x.py")
    mutated = dataclasses.replace(report, target=absolute_target, findings=(finding,))

    serialized = json.dumps(to_sarif(mutated))

    assert absolute_target not in serialized


def test_incomplete_invocation_and_scanner_notifications_are_redacted():
    from vibecheck.export.sarif import to_sarif

    raw_secret = _token("AKIA", "1234567890", "B3VCAB")
    report = _scan_report()
    failed_status = ScannerStatus(
        name="gitleaks",
        kind=ScannerKind.EXTERNAL,
        status=ScannerState.FAILED,
        reason=f"crashed while reading {raw_secret}",
    )
    report = dataclasses.replace(report, scanner_statuses=(failed_status,))

    sarif = to_sarif(report)
    invocation = sarif["runs"][0]["invocations"][0]

    assert invocation["executionSuccessful"] is False
    assert invocation["properties"] == {"incomplete": True}
    notifications = invocation["toolExecutionNotifications"]
    assert notifications
    assert all(item["level"] == "warning" for item in notifications)
    assert raw_secret not in json.dumps(sarif)
    assert "gitleaks" in notifications[0]["message"]["text"]
    assert notifications[0]["descriptor"]["id"] == "gitleaks"


def test_complete_run_has_successful_invocation_without_notifications():
    from vibecheck.export.sarif import to_sarif

    sarif = to_sarif(_complete_scan_report())
    invocation = sarif["runs"][0]["invocations"][0]

    assert invocation["executionSuccessful"] is True
    assert invocation["properties"] == {"incomplete": False}
    assert "toolExecutionNotifications" not in invocation


def test_message_is_title_explanation_and_consequence_redacted():
    from vibecheck.export.sarif import to_sarif

    raw_secret = _token("AKIA", "1234567890", "B3VCAB")
    report = _scan_report()
    finding = dataclasses.replace(
        report.findings[0],
        title=f"Hardcoded {raw_secret}",
        plain_explanation=f"The key {raw_secret} is visible.",
        what_could_happen=f"Anyone can use {raw_secret}.",
    )
    sarif = to_sarif(dataclasses.replace(report, findings=(finding,)))

    message = sarif["runs"][0]["results"][0]["message"]["text"]
    assert "Hardcoded" in message
    assert "The key" in message
    assert "Anyone can use" in message
    assert raw_secret not in message
    assert raw_secret not in json.dumps(sarif)


def test_verify_report_includes_verify_properties():
    from vibecheck.export.sarif import to_sarif

    sarif = to_sarif(_verify_report())
    results = sarif["runs"][0]["results"]

    by_rule = {item["ruleId"]: item for item in results}
    cheated = by_rule["vibecheck.verify.added-suppression"]
    assert cheated["properties"]["verifyStatus"] == "CHEATED"
    assert cheated["properties"]["reasons"] == [
        "Suppression added next to a previously flagged line"
    ]
    assert cheated["ruleIndex"] == 1

    fixed = by_rule["vibecheck.secrets.hardcoded"]
    assert fixed["properties"]["verifyStatus"] == "FIXED"
    assert fixed["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == (
        "src/config.py"
    )


def test_results_use_frozen_finding_order():
    from vibecheck.export.sarif import to_sarif

    report = _scan_report()
    reversed_report = dataclasses.replace(
        report, findings=tuple(reversed(report.findings))
    )

    sarif = to_sarif(reversed_report)
    results = sarif["runs"][0]["results"]

    assert [item["ruleId"] for item in results] == [
        "vibecheck.secrets.hardcoded",
        "vibecheck.auth.open-cors",
        "vibecheck.quality.placeholder",
    ]


def test_export_is_deterministic_for_the_same_report():
    from vibecheck.export.sarif import to_sarif

    report = _scan_report()
    first = json.dumps(to_sarif(report), sort_keys=True)
    second = json.dumps(to_sarif(report), sort_keys=True)

    assert first == second


def test_generated_at_is_the_only_time_sensitive_value():
    from vibecheck.export.sarif import to_sarif

    report = _scan_report()
    same = dataclasses.replace(report, generated_at="2099-01-01T00:00:00Z")
    first = to_sarif(report)
    second = to_sarif(same)

    first["runs"][0]["properties"].pop("generatedAt")
    second["runs"][0]["properties"].pop("generatedAt")
    assert first == second


def test_report_schemas_are_strict_draft_2020_12_and_validate_fixtures():
    import jsonschema

    scan_schema = json.loads(
        (SCHEMAS / "scan-report.schema.json").read_text(encoding="utf-8")
    )
    verify_schema = json.loads(
        (SCHEMAS / "verify-report.schema.json").read_text(encoding="utf-8")
    )

    for schema in (scan_schema, verify_schema):
        assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
        jsonschema.Draft202012Validator.check_schema(schema)

    scan_validator = jsonschema.Draft202012Validator(scan_schema)
    verify_validator = jsonschema.Draft202012Validator(verify_schema)
    scan_validator.validate(model_to_dict(_scan_report()))
    verify_validator.validate(model_to_dict(_verify_report()))

    bad_scan = model_to_dict(_scan_report())
    bad_scan["unexpected"] = True
    assert list(scan_validator.iter_errors(bad_scan))

    bad_finding = model_to_dict(_scan_report())
    bad_finding["findings"][0]["severity"] = "critical"
    assert list(scan_validator.iter_errors(bad_finding))


def test_sarif_recomputes_identity_from_redacted_finding():
    from vibecheck.export.sarif import to_sarif
    from vibecheck.redaction import redact_finding

    raw_secret = _token("AKIA", "1234567890", "B3VCAB")
    report = _scan_report()
    finding = dataclasses.replace(
        report.findings[0],
        id="",
        fingerprint="",
        symbol=None,
        snippet=f"API_KEY = '{raw_secret}'",
    )
    expected = redact_finding(finding)
    assert expected.fingerprint != finding.fingerprint

    sarif = to_sarif(dataclasses.replace(report, findings=(finding,)))
    props = sarif["runs"][0]["results"][0]["properties"]

    assert props["fingerprint"] == expected.fingerprint
    assert props["findingId"] == expected.id
    assert raw_secret not in json.dumps(sarif)


def test_sarif_verify_recomputes_identity_from_redacted_finding():
    from vibecheck.export.sarif import to_sarif
    from vibecheck.redaction import redact_finding

    raw_secret = _token("AKIA", "1234567890", "B3VCAB")
    report = _verify_report()
    raw_finding = report.findings[1].finding
    raw_finding = dataclasses.replace(
        raw_finding,
        id="vc_3333333333333333",
        fingerprint="333" * 21 + "3",
        symbol=None,
        snippet=f"eval('{raw_secret}')",
    )
    report = dataclasses.replace(
        report,
        findings=(report.findings[0], dataclasses.replace(report.findings[1], finding=raw_finding)),
    )
    expected = redact_finding(raw_finding)

    sarif = to_sarif(report)
    by_rule = {result["ruleId"]: result for result in sarif["runs"][0]["results"]}
    props = by_rule["vibecheck.verify.added-suppression"]["properties"]

    assert props["fingerprint"] == expected.fingerprint
    assert props["findingId"] == expected.id
    assert raw_secret not in json.dumps(sarif)


def test_scan_schema_requires_every_declared_model_field():
    from vibecheck.models import Finding, ScanReport

    schema = json.loads(
        (SCHEMAS / "scan-report.schema.json").read_text(encoding="utf-8")
    )
    expected = {field.name for field in dataclasses.fields(ScanReport)}
    assert set(schema["required"]) == expected
    assert set(schema["properties"]) == expected

    finding_schema = schema["$defs"]["finding"]
    expected_finding = {field.name for field in dataclasses.fields(Finding)}
    assert set(finding_schema["required"]) == expected_finding
    assert set(finding_schema["properties"]) == expected_finding
    assert finding_schema["additionalProperties"] is False


def test_custom_deploy_readiness_state_is_pinned_by_schema():
    from vibecheck.export.sarif import to_sarif

    report = _scan_report()
    mutated = dataclasses.replace(
        report,
        readiness=DeployReadiness(
            state=DeployState.READY_TO_SHIP,
            label=DeployState.READY_TO_SHIP.value,
            reasons=(),
        ),
        summary=ScanSummary(total=0, incomplete=False),
        findings=(),
    )
    sarif = to_sarif(mutated)
    assert sarif["runs"][0]["results"] == []

    schema = json.loads(
        (SCHEMAS / "scan-report.schema.json").read_text(encoding="utf-8")
    )
    assert "READY TO SHIP" in schema["$defs"]["readiness"]["properties"]["state"][
        "enum"
    ]
