"""Lazy service bridges for MCP tools."""

from __future__ import annotations

import importlib
from pathlib import Path

from vibecheck.mcp_tools.validation import ServiceUnavailableError, ToolArgumentError
from vibecheck.models import PackageCheckReport, ScanReport, VerifyReport


def _config_root(target: Path) -> Path:
    return target if target.is_dir() else target.parent


def _load_service_config(root: Path, *, offline: bool):
    from vibecheck.config import ScanOverrides, load_config

    return load_config(root, overrides=ScanOverrides(offline=bool(offline)))


def _run_scan_service(target: Path, config: object) -> ScanReport:
    from vibecheck.engine import run_scan

    return run_scan(target, config=config)


def _run_verify_service(
    target: Path,
    *,
    against: Path | None,
    git_base: str | None,
    config: object,
) -> VerifyReport:
    try:
        module = importlib.import_module("vibecheck.verify")
    except ImportError as error:
        raise ServiceUnavailableError("verification service is not available") from error
    runner = getattr(module, "run_verify_command", None)
    if not callable(runner):
        raise ServiceUnavailableError("verification service is not available")
    return runner(target, against=against, git_base=git_base, config=config)


def _manifest_index(target: Path, config: object):
    from vibecheck.filesystem import build_file_index
    from vibecheck.ignore import load_ignore_matcher

    root = _config_root(target)
    file_target = None if target.is_dir() else target.name
    matcher = load_ignore_matcher(root, config, file_target=file_target)
    return build_file_index(target, config=config, matcher=matcher)


def _inspect_packages_service(
    target: Path, *, offline: bool, config: object
) -> PackageCheckReport:
    try:
        manifests_module = importlib.import_module(
            "vibecheck.checks.manifest_parsers"
        )
        intel_module = importlib.import_module("vibecheck.checks.package_intel")
    except ImportError as error:
        raise ServiceUnavailableError(
            "package inspection service is not available"
        ) from error
    parse_manifests = getattr(manifests_module, "parse_manifests", None)
    package_intel_cls = getattr(intel_module, "PackageIntel", None)
    if not callable(parse_manifests) or not callable(package_intel_cls):
        raise ServiceUnavailableError(
            "package inspection service is not available"
        )
    index = _manifest_index(target, config)
    specs = parse_manifests(index)
    intel = package_intel_cls(trusted_packages=config.trusted_packages)
    return intel.run(specs, offline=offline, cache=None)


def _rule_metadata(rule_id: str):
    from vibecheck.rules import get_rule

    try:
        return get_rule(rule_id)
    except KeyError as error:
        raise ToolArgumentError(f"Unknown rule: {rule_id}") from error



def _run_map_bundle_service(
    target: Path, *, config: object, lens_selection: tuple[str, ...]
) -> object:
    try:
        module = importlib.import_module("vibecheck.graph.service")
    except ImportError as error:
        raise ServiceUnavailableError(
            "architecture map service is not available"
        ) from error
    builder = getattr(module, "build_map_bundle", None)
    if not callable(builder):
        raise ServiceUnavailableError("architecture map service is not available")
    return builder(target, config=config, lens_selection=lens_selection)


