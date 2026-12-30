"""Strict-schema and redaction tests for the five VibeCheck MCP tools."""

from __future__ import annotations

import json
import sys
import types
from pathlib import Path

import pytest

from vibecheck.models import (
    PackageCheckReport,
    PackageRecord,
    ScanReport,
    VerifyReport,
    scan_report_from_dict,
    verify_report_from_dict,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "mcp"
PROJECT = FIXTURES / "project"
LEGACY_BASELINE = FIXTURES / "legacy-baseline.json"


def _token(*parts: str) -> str:
    return "".join(parts)


@pytest.fixture(autouse=True)
def _clean_vibecheck_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in (
        "VIBECHECK_OFFLINE",
        "VIBECHECK_FAIL_ON",
        "VIBECHECK_CONFIG",
        "VIBECHECK_CACHE",
        "VIBECHECK_CACHE_DIR",
        "VIBECHECK_CONCURRENCY",
    ):
        monkeypatch.delenv(key, raising=False)


def _scan_payload() -> dict:
    return json.loads((FIXTURES / "scan-report.json").read_text(encoding="utf-8"))


def _scan_report() -> ScanReport:
    return scan_report_from_dict(_scan_payload())


def _verify_report() -> VerifyReport:
    payload = json.loads((FIXTURES / "verify-report.json").read_text(encoding="utf-8"))
    return verify_report_from_dict(payload)


def _project_files() -> list[Path]:
    return sorted(path.relative_to(PROJECT) for path in PROJECT.rglob("*"))


def _assert_canonical_success(response: dict) -> None:
    assert response["isError"] is False
    assert response["content"][0]["type"] == "text"
    assert json.loads(response["content"][0]["text"]) == response["structuredContent"]
    assert response["content"][0]["text"] == json.dumps(
        response["structuredContent"],
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def _install_fake_verify(monkeypatch: pytest.MonkeyPatch, fake) -> None:
    module = types.ModuleType("vibecheck.verify")
    module.run_verify_command = fake
    monkeypatch.setitem(sys.modules, "vibecheck.verify", module)


def _install_fake_package_intel_modules(
    monkeypatch: pytest.MonkeyPatch, calls: list[tuple], report: PackageCheckReport
) -> None:
    manifests_module = types.ModuleType("vibecheck.checks.manifest_parsers")

    def fake_parse_manifests(files):
        calls.append(("parse", type(files).__name__, files.root))
        return ("spec-sentinel",)

    manifests_module.parse_manifests = fake_parse_manifests
    monkeypatch.setitem(
        sys.modules, "vibecheck.checks.manifest_parsers", manifests_module
    )

    intel_module = types.ModuleType("vibecheck.checks.package_intel")

    class FakePackageIntel:
        def __init__(self, *, trusted_packages=()):
            calls.append(("init", tuple(trusted_packages)))

        def run(self, specs, *, offline, cache=None):
            calls.append(("run", specs, offline, cache))
            return report

    intel_module.PackageIntel = FakePackageIntel
    monkeypatch.setitem(sys.modules, "vibecheck.checks.package_intel", intel_module)


def test_tool_list_contains_exact_strict_schemas():
    from vibecheck.mcp_tools import list_tools

    tools = list_tools()
    assert [tool["name"] for tool in tools] == [
        "vibecheck_scan",
        "vibecheck_verify",
        "vibecheck_explain_rule",
        "vibecheck_check_packages",
        "vibecheck_deploy_readiness",
        "vibecheck_map",
        "vibecheck_trace_flow",
        "vibecheck_brief",
    ]
    by_name = {tool["name"]: tool for tool in tools}
    for tool in tools:
        assert tool["description"]
        schema = tool["inputSchema"]
        assert schema["type"] == "object"
        assert schema["additionalProperties"] is False

    scan = by_name["vibecheck_scan"]["inputSchema"]
    assert scan["required"] == ["path"]
    assert set(scan["properties"]) == {
        "path",
        "offline",
        "fail_on",
        "limit",
        "offset",
        "min_severity",
        "summary_only",
    }
    assert scan["properties"]["offline"]["type"] == "boolean"
    assert scan["properties"]["offline"]["default"] is True
    assert scan["properties"]["fail_on"]["default"] == "fix_now"
    assert scan["properties"]["fail_on"]["enum"] == [
        "fix_now",
        "fix_soon",
        "minor",
        "none",
    ]
    assert scan["properties"]["limit"]["type"] == "integer"
    assert scan["properties"]["limit"]["default"] == 25
    assert scan["properties"]["limit"]["minimum"] == 1
    assert scan["properties"]["limit"]["maximum"] == 200
    assert scan["properties"]["offset"]["type"] == "integer"
    assert scan["properties"]["offset"]["default"] == 0
    assert scan["properties"]["offset"]["minimum"] == 0
    assert scan["properties"]["min_severity"]["enum"] == [
        "fix_now",
        "fix_soon",
        "minor",
    ]
    assert scan["properties"]["summary_only"]["type"] == "boolean"
    assert scan["properties"]["summary_only"]["default"] is False

    verify = by_name["vibecheck_verify"]["inputSchema"]
    assert verify["required"] == ["path"]
    assert set(verify["properties"]) == {
        "path",
        "baseline_json",
        "git_base",
        "offline",
        "fail_on",
        "limit",
        "offset",
        "min_severity",
        "summary_only",
    }
    assert verify["properties"]["baseline_json"]["type"] == ["string", "null"]
    assert verify["properties"]["git_base"]["type"] == ["string", "null"]
    assert verify["properties"]["offline"]["default"] is True
    assert verify["properties"]["fail_on"]["default"] == "fix_now"
    assert verify["properties"]["limit"]["default"] == 25
    assert verify["properties"]["limit"]["maximum"] == 200
    assert verify["properties"]["offset"]["default"] == 0
    assert verify["properties"]["min_severity"]["enum"] == [
        "fix_now",
        "fix_soon",
        "minor",
    ]
    assert verify["properties"]["summary_only"]["default"] is False
    assert len(verify["oneOf"]) == 2

    explain = by_name["vibecheck_explain_rule"]["inputSchema"]
    assert explain["required"] == ["rule_id"]
    assert set(explain["properties"]) == {"rule_id"}

    packages = by_name["vibecheck_check_packages"]["inputSchema"]
    assert packages["required"] == ["path"]
    assert packages["properties"]["offline"]["default"] is False

    readiness = by_name["vibecheck_deploy_readiness"]["inputSchema"]
    assert readiness["required"] == ["path"]
    assert readiness["properties"]["offline"]["default"] is True


def test_scan_tool_returns_structured_report_and_enforces_offline(
    monkeypatch: pytest.MonkeyPatch,
):
    from vibecheck.mcp_tools import call_tool

    calls: list[dict[str, object]] = []

    def fake_run_scan(target, *, config, overrides=None, ai_reviewer=None):
        calls.append({"target": Path(target), "config": config})
        return _scan_report()

    monkeypatch.setattr("vibecheck.engine.run_scan", fake_run_scan)
    before = _project_files()

    response = call_tool("vibecheck_scan", {"path": str(PROJECT)})

    _assert_canonical_success(response)
    structured = response["structuredContent"]
    assert structured["report"]["schema_version"] == "2.0"
    assert structured["exit_code"] == 1
    assert calls and calls[0]["target"] == PROJECT
    assert calls[0]["config"].offline is True
    assert _project_files() == before


def test_scan_tool_honours_offline_false_and_fail_on(monkeypatch: pytest.MonkeyPatch):
    from vibecheck.mcp_tools import call_tool

    configs: list[object] = []

    def fake_run_scan(target, *, config, overrides=None, ai_reviewer=None):
        configs.append(config)
        return _scan_report()

    monkeypatch.setattr("vibecheck.engine.run_scan", fake_run_scan)

    none_response = call_tool(
        "vibecheck_scan",
        {"path": str(PROJECT), "offline": False, "fail_on": "none"},
    )
    soon_response = call_tool(
        "vibecheck_scan",
        {"path": str(PROJECT), "offline": False, "fail_on": "fix_soon"},
    )

    assert none_response["structuredContent"]["exit_code"] == 0
    assert soon_response["structuredContent"]["exit_code"] == 1
    assert [item.offline for item in configs] == [False, False]


@pytest.mark.parametrize(
    "arguments",
    [
        {"path": str(PROJECT), "extra": True},
        {"path": str(PROJECT), "fail_on": "critical"},
        {"path": str(PROJECT), "offline": "yes"},
        {"offline": True},
        {"path": ""},
        {"path": str(PROJECT / "does-not-exist")},
    ],
)
def test_scan_tool_rejects_invalid_arguments(
    monkeypatch: pytest.MonkeyPatch, arguments: dict
):
    from vibecheck.mcp_tools import call_tool

    called = False

    def fake_run_scan(*args, **kwargs):
        nonlocal called
        called = True
        return _scan_report()

    monkeypatch.setattr("vibecheck.engine.run_scan", fake_run_scan)
    response = call_tool("vibecheck_scan", arguments)

    assert response["isError"] is True
    assert response["content"][0]["type"] == "text"
    assert "structuredContent" not in response
    assert called is False


def test_scan_tool_redacts_all_response_fields(monkeypatch: pytest.MonkeyPatch):
    from vibecheck.mcp_tools import call_tool
    from vibecheck.redaction import MASK_STARS

    raw_secret = _token("AKIA", "1234567890", "B3VCAB")
    payload = _scan_payload()
    payload["findings"][0]["title"] = f"Hardcoded {raw_secret}"
    payload["findings"][0]["snippet"] = f"API_KEY = '{raw_secret}'"
    payload["findings"][0]["fix_prompt"] = f"Move {raw_secret} out of code."
    payload["scanner_statuses"][0]["reason"] = f"stderr: {raw_secret}"
    payload["readiness"]["reasons"] = [f"leaked {raw_secret}"]
    payload["ai"]["reason"] = f"provider error: {raw_secret}"
    report = scan_report_from_dict(payload)

    monkeypatch.setattr(
        "vibecheck.engine.run_scan",
        lambda target, *, config, overrides=None, ai_reviewer=None: report,
    )
    response = call_tool("vibecheck_scan", {"path": str(PROJECT)})

    serialized = json.dumps(response)
    assert raw_secret not in serialized
    assert MASK_STARS in serialized


def test_scan_tool_maps_config_errors_to_redacted_is_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
    from vibecheck.mcp_tools import call_tool

    (tmp_path / "vibecheck.toml").write_text("offline = [", encoding="utf-8")
    response = call_tool("vibecheck_scan", {"path": str(tmp_path)})

    assert response["isError"] is True
    assert "structuredContent" not in response


def test_verify_requires_exactly_one_valid_source(
    monkeypatch: pytest.MonkeyPatch,
):
    from vibecheck.mcp_tools import call_tool

    called: list[object] = []

    def fake_verify(target, *, against=None, git_base=None, config):
        called.append((against, git_base))
        return _verify_report()

    _install_fake_verify(monkeypatch, fake_verify)

    invalid_inputs = [
        {"path": str(PROJECT)},
        {"path": str(PROJECT), "baseline_json": None},
        {"path": str(PROJECT), "baseline_json": "{}", "git_base": "main"},
        {"path": str(PROJECT), "baseline_json": "{"},
        {"path": str(PROJECT), "baseline_json": "42"},
        {"path": str(PROJECT), "baseline_json": "true"},
    ]
    for arguments in invalid_inputs:
        response = call_tool("vibecheck_verify", arguments)
        assert response["isError"] is True, arguments
    assert called == []


def test_verify_accepts_explicit_null_baseline_when_git_base_is_present(
    monkeypatch: pytest.MonkeyPatch,
):
    from vibecheck.mcp_tools import call_tool

    seen: dict[str, object] = {}

    def fake_verify(target, *, against=None, git_base=None, config):
        seen["against"] = against
        seen["git_base"] = git_base
        return _verify_report()

    _install_fake_verify(monkeypatch, fake_verify)
    response = call_tool(
        "vibecheck_verify",
        {
            "path": str(PROJECT),
            "baseline_json": None,
            "git_base": "origin/main",
        },
    )

    _assert_canonical_success(response)
    assert seen["against"] is None
    assert seen["git_base"] == "origin/main"


def test_verify_input_schema_matches_exactly_one_non_null_source():
    import jsonschema

    from vibecheck.mcp_tools import list_tools

    schema = next(
        tool["inputSchema"]
        for tool in list_tools()
        if tool["name"] == "vibecheck_verify"
    )
    validator = jsonschema.Draft202012Validator(schema)
    assert not list(validator.iter_errors({"path": ".", "baseline_json": "{}"}))
    assert not list(
        validator.iter_errors(
            {"path": ".", "baseline_json": None, "git_base": "main"}
        )
    )
    assert list(validator.iter_errors({"path": "."}))
    assert list(
        validator.iter_errors(
            {"path": ".", "baseline_json": "{}", "git_base": "main"}
        )
    )


def test_verify_accepts_baseline_json_via_temp_file_and_cleans_up(
    monkeypatch: pytest.MonkeyPatch,
):
    from vibecheck.mcp_tools import call_tool

    baseline_text = LEGACY_BASELINE.read_text(encoding="utf-8")
    seen: dict[str, object] = {}

    def fake_verify(target, *, against=None, git_base=None, config):
        seen["against"] = against
        seen["git_base"] = git_base
        seen["config"] = config
        seen["content"] = Path(against).read_text(encoding="utf-8")
        return _verify_report()

    _install_fake_verify(monkeypatch, fake_verify)
    response = call_tool(
        "vibecheck_verify",
        {"path": str(PROJECT), "baseline_json": baseline_text},
    )

    _assert_canonical_success(response)
    assert response["structuredContent"]["report"]["schema_version"] == "2.0"
    assert response["structuredContent"]["exit_code"] == 1
    assert isinstance(seen["against"], Path)
    assert seen["git_base"] is None
    assert seen["content"] == baseline_text
    assert seen["config"].offline is True
    assert not Path(seen["against"]).exists()


def test_verify_accepts_git_base_and_redacts_evidence(
    monkeypatch: pytest.MonkeyPatch,
):
    from vibecheck.mcp_tools import call_tool
    from vibecheck.redaction import MASK_STARS

    raw_secret = _token("AKIA", "1234567890", "B3VCAB")
    payload = json.loads(
        (FIXTURES / "verify-report.json").read_text(encoding="utf-8")
    )
    payload["findings"][1]["finding"]["snippet"] = f"eval('{raw_secret}')"
    payload["findings"][1]["reasons"] = [f"suppression hid {raw_secret}"]
    payload["findings"][1]["evidence"][0]["snippet"] = f"# noqa {raw_secret}"
    report = verify_report_from_dict(payload)

    seen: dict[str, object] = {}

    def fake_verify(target, *, against=None, git_base=None, config):
        seen["against"] = against
        seen["git_base"] = git_base
        return report

    _install_fake_verify(monkeypatch, fake_verify)
    response = call_tool(
        "vibecheck_verify",
        {"path": str(PROJECT), "git_base": "origin/main", "offline": False, "fail_on": "none"},
    )

    _assert_canonical_success(response)
    assert seen["against"] is None
    assert seen["git_base"] == "origin/main"
    assert response["structuredContent"]["exit_code"] == 1
    serialized = json.dumps(response)
    assert raw_secret not in serialized
    assert MASK_STARS in serialized


def test_verify_fail_on_none_without_cheating_returns_zero(
    monkeypatch: pytest.MonkeyPatch,
):
    from vibecheck.mcp_tools import call_tool

    payload = json.loads(
        (FIXTURES / "verify-report.json").read_text(encoding="utf-8")
    )
    payload["scorecard"]["triggered"] = False
    payload["scorecard"]["suppression_count"] = 0
    report = verify_report_from_dict(payload)

    _install_fake_verify(
        monkeypatch,
        lambda target, *, against=None, git_base=None, config: report,
    )
    response = call_tool(
        "vibecheck_verify",
        {"path": str(PROJECT), "git_base": "main", "fail_on": "none"},
    )

    assert response["structuredContent"]["exit_code"] == 0


def test_explain_rule_returns_metadata_and_redacts_errors():
    from vibecheck.mcp_tools import call_tool

    response = call_tool(
        "vibecheck_explain_rule", {"rule_id": "vibecheck.secrets.hardcoded"}
    )
    _assert_canonical_success(response)
    rule = response["structuredContent"]["rule"]
    assert rule["id"] == "vibecheck.secrets.hardcoded"
    assert rule["title"]
    assert rule["remediation"]

    raw_secret = _token("AKIA", "1234567890", "B3VCAB")
    bad = call_tool("vibecheck_explain_rule", {"rule_id": raw_secret})
    assert bad["isError"] is True
    assert raw_secret not in json.dumps(bad)

    extra = call_tool(
        "vibecheck_explain_rule",
        {"rule_id": "vibecheck.secrets.hardcoded", "extra": True},
    )
    assert extra["isError"] is True


def test_check_packages_defaults_offline_false_and_returns_report(
    monkeypatch: pytest.MonkeyPatch,
):
    from vibecheck.mcp_tools import call_tool

    calls: list[tuple] = []
    package_report = PackageCheckReport(
        generated_at="2026-12-26T00:00:00Z",
        target=".",
        packages=(
            PackageRecord(
                name="click",
                ecosystem="pypi",
                declared_in="requirements.txt",
                version_spec="==8.1.8",
            ),
        ),
    )
    _install_fake_package_intel_modules(monkeypatch, calls, package_report)
    before = _project_files()

    default_response = call_tool(
        "vibecheck_check_packages", {"path": str(PROJECT)}
    )
    offline_response = call_tool(
        "vibecheck_check_packages", {"path": str(PROJECT), "offline": True}
    )

    _assert_canonical_success(default_response)
    assert default_response["structuredContent"]["report"]["schema_version"] == "2.0"
    assert default_response["structuredContent"]["report"]["packages"][0]["name"] == "click"
    assert offline_response["structuredContent"]["report"]["packages"][0]["declared_in"] == (
        "requirements.txt"
    )
    assert _project_files() == before

    parses = [call for call in calls if call[0] == "parse"]
    inits = [call for call in calls if call[0] == "init"]
    runs = [call for call in calls if call[0] == "run"]
    assert len(parses) == 2
    assert all(call[1] == "FileIndex" for call in parses)
    assert all(call[2] == PROJECT.resolve() for call in parses)
    assert len(inits) == 2
    assert [call[2] for call in runs] == [False, True]
    assert all(call[1] == ("spec-sentinel",) for call in runs)
    assert all(call[3] is None for call in runs)

    bad = call_tool(
        "vibecheck_check_packages",
        {"path": str(PROJECT / "missing")},
    )
    assert bad["isError"] is True


def test_check_packages_integrates_with_real_2a_service(tmp_path: Path):
    pytest.importorskip("vibecheck.checks.manifest_parsers")
    pytest.importorskip("vibecheck.checks.package_intel")
    from vibecheck.mcp_tools import call_tool

    (tmp_path / "requirements.txt").write_text(
        "reqeusts==1.0.0\nclick==8.1.8\n", encoding="utf-8"
    )

    response = call_tool(
        "vibecheck_check_packages",
        {"path": str(tmp_path), "offline": True},
    )

    _assert_canonical_success(response)
    report = response["structuredContent"]["report"]
    assert report["schema_version"] == "2.0"
    package_names = {package["name"] for package in report["packages"]}
    assert {"reqeusts", "click"} <= package_names
    rule_ids = {finding["canonical_rule_id"] for finding in report["findings"]}
    assert "vibecheck.supply-chain.typosquat" in rule_ids
    assert any(
        status["name"] == "package-registry" and status["status"] == "skipped"
        for status in report["scanner_statuses"]
    )
    assert not (tmp_path / "vibecheck-report.html").exists()


def test_deploy_readiness_returns_only_readiness_and_summary(
    monkeypatch: pytest.MonkeyPatch,
):
    from vibecheck.mcp_tools import call_tool

    seen: list[object] = []

    def fake_run_scan(target, *, config, overrides=None, ai_reviewer=None):
        seen.append(config)
        return _scan_report()

    monkeypatch.setattr("vibecheck.engine.run_scan", fake_run_scan)
    before = _project_files()

    response = call_tool(
        "vibecheck_deploy_readiness", {"path": str(PROJECT)}
    )

    _assert_canonical_success(response)
    structured = response["structuredContent"]
    assert set(structured) == {"readiness", "summary"}
    assert structured["readiness"]["label"] == "DO NOT DEPLOY — CRITICAL LEAKS"
    assert structured["summary"]["total"] == 3
    assert seen and seen[0].offline is True
    assert _project_files() == before


def test_deploy_readiness_rejects_extra_arguments(
    monkeypatch: pytest.MonkeyPatch,
):
    from vibecheck.mcp_tools import call_tool

    response = call_tool(
        "vibecheck_deploy_readiness",
        {"path": str(PROJECT), "fail_on": "none"},
    )
    assert response["isError"] is True


def _run_scan_tool(monkeypatch: pytest.MonkeyPatch, **arguments: object) -> dict:
    from vibecheck.mcp_tools import call_tool

    monkeypatch.setattr(
        "vibecheck.engine.run_scan",
        lambda target, *, config, overrides=None, ai_reviewer=None: _scan_report(),
    )
    payload: dict[str, object] = {"path": str(PROJECT)}
    payload.update(arguments)
    return call_tool("vibecheck_scan", payload)


def test_scan_tool_paginates_findings_with_accurate_metadata(
    monkeypatch: pytest.MonkeyPatch,
):
    first = _run_scan_tool(monkeypatch, limit=1)
    _assert_canonical_success(first)
    structured = first["structuredContent"]
    assert structured["pagination"] == {
        "total_findings": 3,
        "returned_findings": 1,
        "truncated": True,
        "next_offset": 1,
        "omitted_by_severity": 0,
    }
    assert [item["id"] for item in structured["report"]["findings"]] == [
        "vc_0123456789abcdef"
    ]
    assert structured["report"]["summary"]["total"] == 3

    second = _run_scan_tool(monkeypatch, limit=1, offset=1)
    assert second["structuredContent"]["pagination"] == {
        "total_findings": 3,
        "returned_findings": 1,
        "truncated": True,
        "next_offset": 2,
        "omitted_by_severity": 0,
    }
    assert [item["id"] for item in second["structuredContent"]["report"]["findings"]] == [
        "vc_1111111111111111"
    ]

    last = _run_scan_tool(monkeypatch, limit=1, offset=2)
    assert last["structuredContent"]["pagination"] == {
        "total_findings": 3,
        "returned_findings": 1,
        "truncated": False,
        "next_offset": None,
        "omitted_by_severity": 0,
    }
    assert [item["id"] for item in last["structuredContent"]["report"]["findings"]] == [
        "vc_2222222222222222"
    ]

    empty = _run_scan_tool(monkeypatch, limit=1, offset=3)
    assert empty["structuredContent"]["pagination"] == {
        "total_findings": 3,
        "returned_findings": 0,
        "truncated": False,
        "next_offset": None,
        "omitted_by_severity": 0,
    }
    assert empty["structuredContent"]["report"]["findings"] == []


def test_scan_tool_default_limit_returns_everything_for_small_reports(
    monkeypatch: pytest.MonkeyPatch,
):
    response = _run_scan_tool(monkeypatch)

    pagination = response["structuredContent"]["pagination"]
    assert pagination == {
        "total_findings": 3,
        "returned_findings": 3,
        "truncated": False,
        "next_offset": None,
        "omitted_by_severity": 0,
    }
    assert len(response["structuredContent"]["report"]["findings"]) == 3


def test_scan_tool_min_severity_filters_and_reports_omitted_counts(
    monkeypatch: pytest.MonkeyPatch,
):
    soon = _run_scan_tool(monkeypatch, min_severity="fix_soon")
    structured = soon["structuredContent"]
    assert [item["severity"] for item in structured["report"]["findings"]] == [
        "fix_now",
        "fix_soon",
    ]
    assert structured["pagination"] == {
        "total_findings": 3,
        "returned_findings": 2,
        "truncated": False,
        "next_offset": None,
        "omitted_by_severity": 1,
    }

    now = _run_scan_tool(monkeypatch, min_severity="fix_now")
    now_structured = now["structuredContent"]
    assert [item["severity"] for item in now_structured["report"]["findings"]] == [
        "fix_now"
    ]
    assert now_structured["pagination"]["omitted_by_severity"] == 2
    assert now_structured["pagination"]["total_findings"] == 3

    filtered = _run_scan_tool(monkeypatch, min_severity="fix_soon", limit=1)
    filtered_structured = filtered["structuredContent"]
    assert filtered_structured["pagination"] == {
        "total_findings": 3,
        "returned_findings": 1,
        "truncated": True,
        "next_offset": 1,
        "omitted_by_severity": 1,
    }
    assert filtered_structured["report"]["findings"][0]["severity"] == "fix_now"


def test_scan_tool_summary_only_hides_findings_but_keeps_full_summary(
    monkeypatch: pytest.MonkeyPatch,
):
    response = _run_scan_tool(monkeypatch, summary_only=True)

    structured = response["structuredContent"]
    assert structured["report"]["findings"] == []
    assert structured["pagination"] == {
        "total_findings": 3,
        "returned_findings": 0,
        "truncated": True,
        "next_offset": None,
        "omitted_by_severity": 0,
    }
    assert structured["report"]["summary"]["total"] == 3
    assert structured["report"]["summary"]["fix_now"] == 1
    assert structured["report"]["readiness"]["fix_now_count"] == 1
    assert structured["report"]["readiness"]["label"].startswith("DO NOT DEPLOY")
    assert structured["exit_code"] == 1


def test_scan_tool_summary_readiness_and_exit_code_use_full_finding_set(
    monkeypatch: pytest.MonkeyPatch,
):
    response = _run_scan_tool(monkeypatch, limit=1, offset=2)

    structured = response["structuredContent"]
    assert [item["severity"] for item in structured["report"]["findings"]] == ["minor"]
    assert structured["pagination"]["returned_findings"] == 1
    assert structured["pagination"]["truncated"] is False
    assert structured["report"]["summary"]["total"] == 3
    assert structured["report"]["summary"]["fix_now"] == 1
    assert structured["report"]["readiness"]["fix_now_count"] == 1
    assert structured["report"]["readiness"]["critical_secret_count"] == 1
    assert structured["exit_code"] == 1


@pytest.mark.parametrize(
    "arguments",
    [
        {"limit": 0},
        {"limit": 201},
        {"limit": -5},
        {"limit": "25"},
        {"limit": True},
        {"offset": -1},
        {"offset": "0"},
        {"offset": False},
        {"min_severity": "critical"},
        {"min_severity": ""},
        {"summary_only": "yes"},
        {"summary_only": 1},
    ],
)
def test_scan_tool_rejects_out_of_range_budget_arguments(
    monkeypatch: pytest.MonkeyPatch, arguments: dict
):
    called = False

    def fake_run_scan(*args, **kwargs):
        nonlocal called
        called = True
        return _scan_report()

    from vibecheck.mcp_tools import call_tool

    monkeypatch.setattr("vibecheck.engine.run_scan", fake_run_scan)
    payload = {"path": str(PROJECT), **arguments}
    response = call_tool("vibecheck_scan", payload)

    assert response["isError"] is True
    assert "structuredContent" not in response
    assert called is False


def test_scan_tool_pagination_keeps_zero_secret_leakage(
    monkeypatch: pytest.MonkeyPatch,
):
    from vibecheck.redaction import MASK_STARS

    raw_secret = _token("AKIA", "1234567890", "B3VCAB")
    payload = _scan_payload()
    for index, finding in enumerate(payload["findings"]):
        finding["snippet"] = f"KEY_{index} = '{raw_secret}'"
        finding["fix_prompt"] = f"Remove {raw_secret} from finding {index}."
    payload["readiness"]["reasons"] = [f"leaked {raw_secret}"]
    payload["summary"]["incomplete"] = True
    report = scan_report_from_dict(payload)
    monkeypatch.setattr(
        "vibecheck.engine.run_scan",
        lambda target, *, config, overrides=None, ai_reviewer=None: report,
    )

    from vibecheck.mcp_tools import call_tool

    response = call_tool(
        "vibecheck_scan", {"path": str(PROJECT), "limit": 1}
    )

    _assert_canonical_success(response)
    serialized = json.dumps(response)
    assert raw_secret not in serialized
    assert MASK_STARS in serialized
    assert response["structuredContent"]["pagination"]["total_findings"] == 3
    assert response["structuredContent"]["pagination"]["returned_findings"] == 1
    assert response["structuredContent"]["report"]["summary"]["total"] == 3


def _run_verify_tool(
    monkeypatch: pytest.MonkeyPatch, report: VerifyReport, **arguments: object
) -> dict:
    from vibecheck.mcp_tools import call_tool

    _install_fake_verify(
        monkeypatch,
        lambda target, *, against=None, git_base=None, config: report,
    )
    payload: dict[str, object] = {
        "path": str(PROJECT),
        "git_base": "origin/main",
    }
    payload.update(arguments)
    return call_tool("vibecheck_verify", payload)


def test_verify_tool_paginates_findings_and_keeps_full_summary(
    monkeypatch: pytest.MonkeyPatch,
):
    report = _verify_report()

    first = _run_verify_tool(monkeypatch, report, limit=1)
    _assert_canonical_success(first)
    structured = first["structuredContent"]
    assert [item["finding"]["id"] for item in structured["report"]["findings"]] == [
        "vc_0123456789abcdef"
    ]
    assert structured["pagination"] == {
        "total_findings": 2,
        "returned_findings": 1,
        "truncated": True,
        "next_offset": 1,
        "omitted_by_severity": 0,
    }
    assert structured["report"]["summary"]["total"] == 2
    assert structured["report"]["summary"]["cheated"] == 1
    assert structured["report"]["scorecard"]["triggered"] is True
    assert structured["exit_code"] == 1

    last = _run_verify_tool(monkeypatch, report, limit=1, offset=1)
    assert last["structuredContent"]["pagination"] == {
        "total_findings": 2,
        "returned_findings": 1,
        "truncated": False,
        "next_offset": None,
        "omitted_by_severity": 0,
    }

    summary_only = _run_verify_tool(monkeypatch, report, summary_only=True)
    summary_structured = summary_only["structuredContent"]
    assert summary_structured["report"]["findings"] == []
    assert summary_structured["pagination"] == {
        "total_findings": 2,
        "returned_findings": 0,
        "truncated": True,
        "next_offset": None,
        "omitted_by_severity": 0,
    }
    assert summary_structured["report"]["summary"]["total"] == 2
    assert summary_structured["exit_code"] == 1


def test_verify_tool_min_severity_filters_without_changing_summary(
    monkeypatch: pytest.MonkeyPatch,
):
    payload = json.loads(
        (FIXTURES / "verify-report.json").read_text(encoding="utf-8")
    )
    payload["findings"][1]["finding"]["severity"] = "minor"
    report = verify_report_from_dict(payload)

    response = _run_verify_tool(monkeypatch, report, min_severity="fix_now")

    structured = response["structuredContent"]
    assert [item["finding"]["severity"] for item in structured["report"]["findings"]] == [
        "fix_now"
    ]
    assert structured["pagination"] == {
        "total_findings": 2,
        "returned_findings": 1,
        "truncated": False,
        "next_offset": None,
        "omitted_by_severity": 1,
    }
    assert structured["report"]["summary"]["total"] == 2
    assert structured["report"]["summary"]["cheated"] == 1


def test_verify_tool_rejects_out_of_range_budget_arguments(
    monkeypatch: pytest.MonkeyPatch,
):
    called = False

    def fake_verify(*args, **kwargs):
        nonlocal called
        called = True
        return _verify_report()

    _install_fake_verify(monkeypatch, fake_verify)

    from vibecheck.mcp_tools import call_tool

    response = call_tool(
        "vibecheck_verify",
        {
            "path": str(PROJECT),
            "git_base": "origin/main",
            "limit": 201,
        },
    )
    assert response["isError"] is True
    assert called is False


def test_unknown_tool_raises_for_protocol_layer():
    from vibecheck.mcp_tools import UnknownToolError, call_tool

    with pytest.raises(UnknownToolError):
        call_tool("not-a-tool", {})
