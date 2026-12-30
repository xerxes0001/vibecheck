"""Doctor JSON and terminal renderers."""

from __future__ import annotations

import json
import textwrap

from vibecheck._doctor_models import DoctorReport
from vibecheck.models import model_to_dict


def doctor_to_json(report: DoctorReport) -> str:
    """Serialize a doctor report deterministically with the canonical keys."""
    return json.dumps(model_to_dict(report), indent=2, ensure_ascii=False) + "\n"


def render_doctor(report: DoctorReport, *, compact: bool = False, width: int = 80) -> str:
    """Render a human-readable scanner inventory with fallback coverage."""
    installed = [item for item in report.scanners if item.installed]
    missing = [item for item in report.scanners if not item.installed]
    fallback_ids = {rule_id for item in missing for rule_id in item.fallback_rule_ids}
    fallback_count = len(fallback_ids.intersection(rule.id for rule in report.builtin_coverage))
    lines = [
        f"VibeCheck doctor — offline ({report.platform or 'unknown platform'})",
        f"Scanners: {len(installed)} installed, {len(missing)} missing",
    ]
    if compact:
        for label, items in (("Installed", installed), ("Missing", missing)):
            if items:
                lines.append(f"{label}: " + ", ".join(item.name for item in items))
        lines.append(f"Built-in fallbacks: {fallback_count}")
        if missing:
            lines.append("Details: vibecheck doctor --full")
        return "\n".join(
            textwrap.fill(line, width=max(width, 12), subsequent_indent="  ", break_on_hyphens=False)
            for line in lines
        )

    lines.append("")
    if installed:
        lines.append("Installed:")
        for item in installed:
            lines.append(f"  {item.name}  {item.version or '(version unavailable)'}")
    if missing:
        lines.append("Missing (optional):")
        for item in missing:
            lines.append(f"  {item.name}")
            lines.append(f"    {item.install_command}")
            if item.fallback_rule_ids:
                lines.append("    Built-in fallback rules:")
                lines.extend(f"      {rule_id}" for rule_id in item.fallback_rule_ids)
    lines.append("")
    lines.append(f"Built-in fallbacks: {fallback_count}")
    lines.append(f"All built-in rules: {len(report.builtin_coverage)}")
    limits = report.limits
    lines.extend([
        "Limits:",
        f"  workers={limits.concurrency}, cache={'on' if limits.cache_enabled else 'off'}",
        f"  runner_timeout={limits.runner_timeout_seconds:g}s",
        f"  scan_timeout={limits.scan_timeout_seconds:g}s",
        f"  max_files={limits.max_files}",
        f"  max_file_bytes={limits.max_file_bytes}",
    ])
    return "\n".join(lines)

