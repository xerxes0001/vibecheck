"""Offline scanner inventory for ``vibecheck doctor``."""

from __future__ import annotations

import shutil
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

from vibecheck._doctor_models import (
    BuiltinRuleCoverage,
    DoctorLimits,
    DoctorReport,
    DoctorSummary,
    InstallHint,
    ScannerInventory,
)
from vibecheck._doctor_probes import (
    _TOOL_SPECS,
    EXTERNAL_SCANNER_NAMES,
    PROBE_TIMEOUT_SECONDS,
    _builtin_coverage,
    _clean_version,
    _install_command_for,
    _limits_from,
    _probe_env,
    current_platform,
)
from vibecheck._doctor_render import doctor_to_json, render_doctor
from vibecheck.config import VibeCheckConfig, load_config


def _resolve_binary(binary: str) -> str | None:
    """Find *binary* on PATH or next to the active Python interpreter."""
    if not binary:
        return None
    found = shutil.which(binary)
    if found:
        return found
    sibling = Path(sys.executable).absolute().parent / binary
    if sibling.is_file():
        return str(sibling)
    return None



def _probe_version(executable: str, probe_args: Sequence[str]) -> str | None:
    """Ask *executable* for its version, never waiting more than two seconds."""
    try:
        completed = subprocess.run(
            [executable, *probe_args],
            capture_output=True,
            timeout=PROBE_TIMEOUT_SECONDS,
            check=False,
            shell=False,
            stdin=subprocess.DEVNULL,
            env=_probe_env(),
            text=True,
            errors="replace",
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0:
        return None
    output = completed.stdout or ""
    if not output.strip():
        output = completed.stderr or ""
    return _clean_version(output)



def collect_doctor_report(root: Path | str, config: VibeCheckConfig | None = None) -> DoctorReport:
    """Build the offline scanner inventory for *root* and *config*."""
    if config is None:
        config = load_config(Path(root))
    os_name = current_platform()
    probed: dict[str, str | None] = {}
    scanners: list[ScannerInventory] = []
    for spec in _TOOL_SPECS:
        resolved = _resolve_binary(spec.binary)
        installed = resolved is not None
        version: str | None = None
        if resolved is not None:
            if resolved not in probed:
                probed[resolved] = _probe_version(resolved, spec.probe_args)
            version = probed[resolved]
        scanners.append(
            ScannerInventory(
                name=spec.name,
                binary=spec.binary,
                installed=installed,
                version=version,
                install_command=_install_command_for(spec, os_name),
                install_hints=spec.install_hints,
                fallback_rule_ids=spec.fallback_rule_ids,
                note=spec.note,
            )
        )
    installed_count = sum(1 for item in scanners if item.installed)
    return DoctorReport(
        platform=os_name,
        offline=True,
        scanners=tuple(scanners),
        builtin_coverage=_builtin_coverage(),
        limits=_limits_from(config),
        summary=DoctorSummary(
            installed=installed_count,
            missing=len(scanners) - installed_count,
            total=len(scanners),
        ),
    )




__all__ = [


    "EXTERNAL_SCANNER_NAMES",


    "PROBE_TIMEOUT_SECONDS",


    "BuiltinRuleCoverage",


    "DoctorLimits",


    "DoctorReport",


    "DoctorSummary",


    "InstallHint",


    "ScannerInventory",


    "collect_doctor_report",


    "current_platform",


    "doctor_to_json",


    "render_doctor",


]
