"""Wave 1 identity and facade tests for decomposed modules."""

from __future__ import annotations


def test_models_package_preserves_identity_and_surface() -> None:
    import vibecheck.models as facade
    from vibecheck.models.enums import Severity
    from vibecheck.models.finding import Finding

    assert facade.Severity is Severity
    assert facade.Finding is Finding
    assert set(facade.__all__) >= {
        "Finding",
        "ScanReport",
        "model_to_dict",
        "normalize_relative_path",
    }


def test_graph_models_split_preserves_identity() -> None:
    import vibecheck.graph.models as facade
    from vibecheck.graph.model_types import GraphNode, RepoGraph

    assert facade.RepoGraph is RepoGraph
    assert facade.GraphNode is GraphNode
    assert RepoGraph(schema_version="2.1").schema_version == "2.1"


def test_rules_facade_reexports_catalog_and_lookup() -> None:
    import vibecheck.rules as facade
    from vibecheck.rule_catalog import RULES

    assert facade.RULES is RULES
    assert facade.get_rule("vibecheck.lens.architecture.god-module").default_enabled is True


def test_redaction_package_preserves_constants_and_identity() -> None:
    from vibecheck.redaction import MASK_STARS, redact_text
    from vibecheck.redaction.text import redact_text as text_impl

    assert redact_text is text_impl
    redacted = redact_text("AKIA1234567890B3VC")
    assert "1234567890" not in redacted
    assert MASK_STARS in redacted


def test_filesystem_package_preserves_identity() -> None:
    from vibecheck.filesystem import FileIndex, build_file_index
    from vibecheck.filesystem.index import FileIndex as IndexImpl

    assert FileIndex is IndexImpl
    assert callable(build_file_index)


def test_config_split_preserves_defaults_and_imports() -> None:
    from pathlib import Path

    from vibecheck._config_defaults import VibeCheckConfig as DefaultsConfig
    from vibecheck.config import VibeCheckConfig, load_config

    assert VibeCheckConfig is DefaultsConfig
    assert load_config(Path(".")).concurrency == 4


def test_analytics_facade_preserves_public_functions() -> None:
    import vibecheck.graph.analytics as facade
    from vibecheck.graph.cycles import detect_cycles
    from vibecheck.graph.trace import trace_flow

    assert facade.detect_cycles is detect_cycles
    assert facade.trace_flow is trace_flow


def test_builder_split_preserves_ids_and_validation() -> None:
    from vibecheck.graph.builder import build_node_id, validate_graph
    from vibecheck.graph.graph_validation import validate_graph as validate_impl
    from vibecheck.graph.node_builder import build_node_id as node_id_impl

    assert build_node_id is node_id_impl
    assert validate_graph is validate_impl


def test_lexer_and_manifest_packages_preserve_identity() -> None:
    from vibecheck.graph.extractors.js_lexer import Token
    from vibecheck.graph.extractors.js_lexer.models import Token as TokenImpl
    from vibecheck.graph.extractors.manifests import PackageSpec
    from vibecheck.graph.extractors.manifests.models import PackageSpec as SpecImpl

    assert Token is TokenImpl
    assert PackageSpec is SpecImpl


def test_extractor_packages_keep_public_objects() -> None:
    from vibecheck.graph.extractors.api import RouteDef, extract_routes
    from vibecheck.graph.extractors.api.models import RouteDef as RouteImpl
    from vibecheck.graph.extractors.database import DbTable
    from vibecheck.graph.extractors.database.models import DbTable as TableImpl
    from vibecheck.graph.extractors.services import extract_service_calls

    assert RouteDef is RouteImpl
    assert DbTable is TableImpl
    assert callable(extract_routes)
    assert callable(extract_service_calls)


def test_anticheat_package_preserves_detectors() -> None:
    from vibecheck.anticheat import AntiCheatEvent, detect_suppressions
    from vibecheck.anticheat.models import AntiCheatEvent as EventImpl
    from vibecheck.anticheat.suppressions import detect_suppressions as impl

    assert AntiCheatEvent is EventImpl
    assert detect_suppressions is impl


def test_check_helpers_are_private_and_base_is_small() -> None:
    from pathlib import Path

    from vibecheck.checks._context import Check as ContextCheck
    from vibecheck.checks.base import Check, CheckContext, CheckResult

    assert Check is ContextCheck
    assert CheckContext.__name__ == "CheckContext"
    assert CheckResult.__name__ == "CheckResult"
    for path in (
        "src/vibecheck/checks/base.py",
        "src/vibecheck/checks/auth_session.py",
        "src/vibecheck/checks/deploy_config.py",
        "src/vibecheck/checks/package_intel.py",
    ):
        assert len(Path(path).read_text(encoding="utf-8").splitlines()) < 400


def test_reviewer_split_preserves_public_surface() -> None:
    from vibecheck.ai._review_parse import extract_review_payload
    from vibecheck.ai.reviewer import OpenAICompatibleReviewer, dry_run_payload

    assert callable(extract_review_payload)
    assert callable(dry_run_payload)
    assert OpenAICompatibleReviewer.__name__ == "OpenAICompatibleReviewer"


def test_diff_split_keeps_seams(monkeypatch) -> None:
    import vibecheck.diff as diff_module
    from vibecheck._diff_models import DiffSnapshot

    assert diff_module.DiffSnapshot is DiffSnapshot
    assert hasattr(diff_module, "_run_git")
    monkeypatch.setattr(diff_module, "MAX_UNTRACKED_BYTES", 32)
    assert diff_module.MAX_UNTRACKED_BYTES == 32


def test_doctor_and_verify_splits() -> None:
    from vibecheck import doctor, verify
    from vibecheck._doctor_models import DoctorReport
    from vibecheck._verify_classify import classify_verification

    assert doctor.DoctorReport is DoctorReport
    assert verify.classify_verification is classify_verification
    assert callable(doctor._resolve_binary)
    assert callable(verify.get_rule)


def test_engine_split_preserves_run_scan_seam(monkeypatch) -> None:
    from vibecheck import engine
    from vibecheck._engine_summary import _build_summary

    assert callable(engine.run_scan)
    assert callable(engine.default_runners)
    monkeypatch.setattr(engine, "default_runners", lambda: ())
    assert engine.default_runners() == ()
    assert callable(_build_summary)


def test_text_and_prompt_exports_stay_stable() -> None:
    from vibecheck.export._prompt_sections import _sanitize_inline
    from vibecheck.export.prompt_bundle import render_prompt_bundle, write_prompt_bundle
    from vibecheck.report._text_common import _safe_text
    from vibecheck.report.text import render_report, render_verify_report

    assert callable(render_prompt_bundle) and callable(write_prompt_bundle)
    assert callable(render_report) and callable(render_verify_report)
    assert callable(_sanitize_inline) and callable(_safe_text)


def test_runner_base_facade_preserves_all() -> None:
    import vibecheck.runners.base as facade
    from vibecheck.runners._runner_models import RunnerContext, ToolResult

    assert facade.RunnerContext is RunnerContext
    assert facade.ToolResult is ToolResult
    assert callable(facade.run_tool) and callable(facade.resolve_binary)


def test_public_all_contracts_survive_the_splits() -> None:
    from vibecheck.ai import reviewer
    from vibecheck.checks import deploy_config

    assert reviewer.__all__ == [
        "AIReviewer",
        "OpenAICompatibleReviewer",
        "SemanticAIReviewer",
        "create_reviewer",
        "dry_run_payload",
    ]
    assert deploy_config.__all__ == [
        "CHECKS",
        "RULE_METADATA",
        "DeployConfigCheck",
        "deploy_config_check",
    ]
    for name in reviewer.__all__:
        assert hasattr(reviewer, name)
    for name in deploy_config.__all__:
        assert hasattr(deploy_config, name)
