"""Tool probe specifications and config helpers for doctor."""

from __future__ import annotations

import os
import platform
import re
import unicodedata

from vibecheck._doctor_models import (
    BuiltinRuleCoverage,
    DoctorLimits,
    InstallHint,
    _ToolSpec,
)
from vibecheck.config import VibeCheckConfig
from vibecheck.redaction import redact_text
from vibecheck.rules import list_rules

PROBE_TIMEOUT_SECONDS = 2.0
VERSION_MAX_CHARS = 40
_ANSI_ESCAPE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_WHITESPACE = re.compile(r"\s+")
_CONTROL_CATEGORIES = frozenset({"Cc", "Cf"})

_PROBE_ENV_KEYS = (
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "TEMP",
    "TMP",
    "SYSTEMROOT",
    "WINDIR",
    "PATHEXT",
    "COMSPEC",
    "USERPROFILE",
)


def _hints(linux: str, macos: str, windows: str) -> tuple[InstallHint, ...]:
    return (
        InstallHint(os="linux", command=linux),
        InstallHint(os="macos", command=macos),
        InstallHint(os="windows", command=windows),
    )


_NODE_HINTS = _hints(
    "sudo apt-get install -y nodejs npm",
    "brew install node",
    "winget install OpenJS.NodeJS.LTS",
)


def _python_tool_hints(package: str, brew_formula: str) -> tuple[InstallHint, ...]:
    return _hints(
        f"pipx install {package}",
        f"brew install {brew_formula}",
        f"pipx install {package}",
    )


_TOOL_SPECS: tuple[_ToolSpec, ...] = (
    _ToolSpec(
        name="bandit",
        binary="bandit",
        probe_args=("--version",),
        fallback_rule_ids=(
            "vibecheck.deploy.shell-injection",
            "vibecheck.deploy.sql-injection",
            "vibecheck.secrets.hardcoded",
            "vibecheck.quality.debug-enabled",
        ),
        install_hints=_python_tool_hints("bandit", "bandit"),
    ),
    _ToolSpec(
        name="eslint",
        binary="eslint",
        probe_args=("--version",),
        fallback_rule_ids=(
            "vibecheck.quality.swallowed-error",
            "vibecheck.quality.empty-function",
            "vibecheck.auth.open-cors",
        ),
        install_hints=_hints(
            "npm install -g eslint",
            "brew install eslint",
            "npm install -g eslint",
        ),
    ),
    _ToolSpec(
        name="gitleaks",
        binary="gitleaks",
        probe_args=("version",),
        fallback_rule_ids=(
            "vibecheck.secrets.hardcoded",
            "vibecheck.secrets.client-exposure",
            "vibecheck.secrets.unignored-env-file",
            "vibecheck.deploy.secret-in-build-arg",
        ),
        install_hints=_hints(
            "go install github.com/gitleaks/gitleaks/v8@v8.30.1",
            "brew install gitleaks",
            "winget install zricethezav.gitleaks",
        ),
    ),
    _ToolSpec(
        name="npm",
        binary="npm",
        probe_args=("--version",),
        fallback_rule_ids=(
            "vibecheck.supply-chain.nonexistent-package",
            "vibecheck.supply-chain.typosquat",
            "vibecheck.supply-chain.new-package",
        ),
        install_hints=_NODE_HINTS,
        note="Node.js also supplies npm audit.",
    ),
    _ToolSpec(
        name="npm-audit",
        binary="npm",
        probe_args=("--version",),
        fallback_rule_ids=(
            "vibecheck.supply-chain.nonexistent-package",
            "vibecheck.supply-chain.new-package",
            "vibecheck.supply-chain.typosquat",
            "vibecheck.quality.undeclared-import",
        ),
        install_hints=_NODE_HINTS,
        note="Runs as npm audit against an existing package-lock.json.",
    ),
    _ToolSpec(
        name="pip-audit",
        binary="pip-audit",
        probe_args=("--version",),
        fallback_rule_ids=(
            "vibecheck.supply-chain.nonexistent-package",
            "vibecheck.supply-chain.new-package",
            "vibecheck.supply-chain.typosquat",
            "vibecheck.quality.undeclared-import",
        ),
        install_hints=_python_tool_hints("pip-audit", "pip-audit"),
    ),
    _ToolSpec(
        name="ruff",
        binary="ruff",
        probe_args=("--version",),
        fallback_rule_ids=(
            "vibecheck.quality.empty-function",
            "vibecheck.quality.placeholder",
            "vibecheck.quality.swallowed-error",
            "vibecheck.quality.undeclared-import",
        ),
        install_hints=_hints(
            "pipx install ruff",
            "brew install ruff",
            "winget install --id astral-sh.ruff",
        ),
    ),
    _ToolSpec(
        name="semgrep",
        binary="semgrep",
        probe_args=("--version",),
        fallback_rule_ids=(
            "vibecheck.deploy.shell-injection",
            "vibecheck.deploy.sql-injection",
            "vibecheck.deploy.path-traversal",
            "vibecheck.auth.open-cors",
            "vibecheck.quality.debug-enabled",
        ),
        install_hints=_python_tool_hints("semgrep", "semgrep"),
    ),
)

EXTERNAL_SCANNER_NAMES: tuple[str, ...] = tuple(
    sorted(spec.name for spec in _TOOL_SPECS if spec.name != "npm")
)



def _probe_env() -> dict[str, str]:
    env = {key: os.environ[key] for key in _PROBE_ENV_KEYS if key in os.environ}
    env.setdefault("PATH", os.defpath)
    env["NO_COLOR"] = "1"
    env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    return env


def _clean_version(raw: str) -> str | None:
    for candidate in raw.splitlines():
        cleaned = _ANSI_ESCAPE.sub("", candidate)
        cleaned = "".join(
            ch for ch in cleaned if unicodedata.category(ch) not in _CONTROL_CATEGORIES
        )
        cleaned = _WHITESPACE.sub(" ", cleaned).strip()
        if not cleaned:
            continue
        bounded = redact_text(cleaned)[:VERSION_MAX_CHARS].strip()
        return bounded or None
    return None




def _install_command_for(spec: _ToolSpec, os_name: str) -> str:
    for hint in spec.install_hints:
        if hint.os == os_name:
            return hint.command
    linux = next(hint for hint in spec.install_hints if hint.os == "linux")
    return linux.command


def _limits_from(config: VibeCheckConfig) -> DoctorLimits:
    return DoctorLimits(
        concurrency=config.concurrency,
        runner_timeout_seconds=config.runner_timeout_seconds,
        scan_timeout_seconds=config.scan_timeout_seconds,
        max_files=config.max_files,
        max_file_bytes=config.max_file_bytes,
        max_total_file_bytes=config.max_total_file_bytes,
        max_scanner_output_bytes=config.max_scanner_output_bytes,
        ai_max_files=config.ai_max_files,
        cache_enabled=config.cache_enabled,
    )


def _builtin_coverage() -> tuple[BuiltinRuleCoverage, ...]:
    return tuple(
        BuiltinRuleCoverage(
            id=rule.id,
            title=rule.title,
            category=rule.category,
            severity=rule.severity,
        )
        for rule in list_rules(source="builtin")
    )


def current_platform() -> str:
    """Return ``linux``, ``macos``, ``windows`` or a lowercase fallback."""
    system = platform.system().strip().lower()
    return {"linux": "linux", "darwin": "macos", "windows": "windows"}.get(
        system, system or "unknown"
    )


