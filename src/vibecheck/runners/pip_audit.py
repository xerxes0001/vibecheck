"""pip-audit runner restricted to preflighted, sandboxed manifests only.

Order of operations is fixed: offline skip (no tool resolution or spawn), then
strict read-only manifest preflight, then tool resolution, then a subprocess
that only ever sees VibeCheck-generated sandbox files, never the scanned folder.
Raw dependency descriptions and tool error text are discarded.
"""

from __future__ import annotations

import json
import os
import re
import stat
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .. import masking, proc
from ..detect import ProjectInfo
from ..models import CheckStatus
from . import base

TOOL_ID = "pip-audit"
RULE_ID = "pip-audit/vulnerable-dependency"

_OFFLINE_REASON = (
    "Skipped because --offline is on; pip-audit needs internet access to look up "
    "known vulnerabilities."
)
_TOOL_MISSING_REASON = (
    "pip-audit was not found in VibeCheck's Python environment or on PATH. "
    "Install pip-audit 2.10.1 in the same Python as VibeCheck."
)
_UNSAFE_PYLOCK_REASON = "pylock.toml contains entries VibeCheck cannot check safely."
_UNSAFE_REQUIREMENTS_REASON = (
    "requirements.txt contains entries VibeCheck cannot check safely. Only exact "
    "name==version pins are supported."
)
_NO_PACKAGES_REASON = "pylock.toml lists no packages to check."

_NAME_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+!-]*$")
_REQ_PIN_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*==\s*([A-Za-z0-9][A-Za-z0-9._+!-]*)\s*(?:#.*)?$"
)
_BANNED_PYLOCK_KEYS = frozenset({"vcs", "directory", "archive", "path", "editable"})
_ALLOWED_URL_HOSTS = frozenset({"files.pythonhosted.org", "pypi.org"})
_MAX_MANIFEST_BYTES = 2 * 1024 * 1024


@dataclass
class _ManifestPlan:
    kind: str
    pylock_bytes: bytes | None = None
    pins_text: str = ""
    lines: dict[str, int] = field(default_factory=dict)


def _skipped(reason_code: str, reason: str) -> base.RunnerOutcome:
    return base.RunnerOutcome(
        tool=TOOL_ID,
        status=CheckStatus.SKIPPED,
        reason_code=reason_code,
        reason=reason,
    )


def _failed(
    reason_code: str,
    reason: str,
    version: str | None,
    findings: list[base.RawFinding] | None = None,
) -> base.RunnerOutcome:
    return base.RunnerOutcome(
        tool=TOOL_ID,
        status=CheckStatus.FAILED,
        reason_code=reason_code,
        reason=reason,
        raw_findings=list(findings or []),
        version=version,
    )


def _is_regular_non_symlink_file(path: Path) -> bool:
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(info.st_mode)


def _read_bytes_bounded(path: Path, max_bytes: int) -> bytes | None:
    try:
        if path.is_symlink() or not path.is_file():
            return None
        with open(path, "rb") as handle:
            data = handle.read(max_bytes + 1)
    except (OSError, RuntimeError, ValueError):
        return None
    if len(data) > max_bytes:
        return None
    return data


def _canonical_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _allowed_url(url: str) -> bool:
    if not url or any(ord(ch) < 0x20 or ch.isspace() for ch in url):
        return False
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    if parsed.scheme.lower() not in {"http", "https"}:
        return False
    host = parsed.hostname
    return host is not None and host.lower() in _ALLOWED_URL_HOSTS


def _pylock_metadata_safe(value: object) -> bool:
    if isinstance(value, dict):
        for key, child in value.items():
            if not isinstance(key, str):
                return False
            lower_key = key.lower()
            if lower_key in _BANNED_PYLOCK_KEYS:
                return False
            if lower_key == "url":
                if not isinstance(child, str) or not _allowed_url(child):
                    return False
            if not _pylock_metadata_safe(child):
                return False
        return True
    if isinstance(value, list):
        return all(_pylock_metadata_safe(item) for item in value)
    if value is None or isinstance(value, (str, int, float, bool)):
        return True
    return False


def _validate_pylock(data: bytes) -> tuple[str, str]:
    if b"\x00" in data:
        return "unsafe_or_unsupported_entry", _UNSAFE_PYLOCK_REASON
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return "unsafe_or_unsupported_entry", _UNSAFE_PYLOCK_REASON
    try:
        parsed = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError):
        return "unsafe_or_unsupported_entry", _UNSAFE_PYLOCK_REASON
    if not isinstance(parsed, dict) or not _pylock_metadata_safe(parsed):
        return "unsafe_or_unsupported_entry", _UNSAFE_PYLOCK_REASON
    lock_version = parsed.get("lock-version")
    if not isinstance(lock_version, str) or not lock_version.strip():
        return "unsafe_or_unsupported_entry", _UNSAFE_PYLOCK_REASON
    packages = parsed.get("packages")
    if packages is None:
        return "unsupported_manifest", _NO_PACKAGES_REASON
    if not isinstance(packages, list):
        return "unsafe_or_unsupported_entry", _UNSAFE_PYLOCK_REASON
    if not packages:
        return "unsupported_manifest", _NO_PACKAGES_REASON

    for package in packages:
        if not isinstance(package, dict):
            return "unsafe_or_unsupported_entry", _UNSAFE_PYLOCK_REASON
        name = package.get("name")
        version = package.get("version")
        if not isinstance(name, str) or _NAME_VERSION_RE.fullmatch(name) is None:
            return "unsafe_or_unsupported_entry", _UNSAFE_PYLOCK_REASON
        if not isinstance(version, str) or _NAME_VERSION_RE.fullmatch(version) is None:
            return "unsafe_or_unsupported_entry", _UNSAFE_PYLOCK_REASON
        if "wheels" in package:
            wheels = package.get("wheels")
            if not isinstance(wheels, list) or not all(isinstance(wheel, dict) for wheel in wheels):
                return "unsafe_or_unsupported_entry", _UNSAFE_PYLOCK_REASON
        if "sdist" in package and not isinstance(package.get("sdist"), dict):
            return "unsafe_or_unsupported_entry", _UNSAFE_PYLOCK_REASON
        if not _pylock_metadata_safe(package):
            return "unsafe_or_unsupported_entry", _UNSAFE_PYLOCK_REASON
    return "", ""


def _preflight_pylock(path: Path) -> tuple[_ManifestPlan | None, str, str]:
    data = _read_bytes_bounded(path, _MAX_MANIFEST_BYTES)
    if data is None:
        return None, "unsafe_or_unsupported_entry", _UNSAFE_PYLOCK_REASON
    reason_code, reason = _validate_pylock(data)
    if reason_code:
        return None, reason_code, reason
    return _ManifestPlan(kind="pylock", pylock_bytes=data), "", ""


def _preflight_requirements(path: Path) -> tuple[_ManifestPlan | None, str, str]:
    data = _read_bytes_bounded(path, _MAX_MANIFEST_BYTES)
    if data is None or b"\x00" in data:
        return None, "unsafe_or_unsupported_entry", _UNSAFE_REQUIREMENTS_REASON
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None, "unsafe_or_unsupported_entry", _UNSAFE_REQUIREMENTS_REASON

    lines: dict[str, int] = {}
    versions: dict[str, str] = {}
    pins: list[str] = []
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _REQ_PIN_RE.match(raw_line)
        if match is None:
            return None, "unsafe_or_unsupported_entry", _UNSAFE_REQUIREMENTS_REASON
        name, version = match.group(1), match.group(2)
        canonical = _canonical_name(name)
        if canonical in versions:
            if versions[canonical] != version:
                return None, "unsafe_or_unsupported_entry", _UNSAFE_REQUIREMENTS_REASON
            continue
        versions[canonical] = version
        lines[canonical] = line_number
        pins.append(f"{name}=={version}\n")
    if not pins:
        return (
            None,
            "unsafe_or_unsupported_entry",
            "requirements.txt has no exact-pinned packages to check.",
        )
    return (
        _ManifestPlan(kind="requirements", pins_text="".join(pins), lines=lines),
        "",
        "",
    )


def _preflight(project: ProjectInfo) -> tuple[_ManifestPlan | None, base.RunnerOutcome | None]:
    root = project.root
    pylock = root / "pylock.toml"
    if _is_regular_non_symlink_file(pylock):
        plan, reason_code, reason = _preflight_pylock(pylock)
        if plan is None:
            return None, _skipped(reason_code, reason)
        return plan, None
    requirements = root / "requirements.txt"
    if _is_regular_non_symlink_file(requirements):
        plan, reason_code, reason = _preflight_requirements(requirements)
        if plan is None:
            return None, _skipped(reason_code, reason)
        return plan, None
    pyproject = root / "pyproject.toml"
    if _is_regular_non_symlink_file(pyproject):
        return None, _skipped(
            "unsupported_manifest",
            "Only pyproject.toml was found; pip-audit can safely check only pylock.toml "
            "or an exact-pinned requirements.txt.",
        )
    return None, _skipped(
        "no_manifest",
        "No pylock.toml or requirements.txt was found to check.",
    )


def _prepare_sandbox_copy(plan: _ManifestPlan, sandbox: Path) -> None:
    sandbox.mkdir(parents=True, exist_ok=True)
    if plan.kind == "pylock":
        if plan.pylock_bytes is None:
            raise ValueError("missing pylock bytes")
        target = sandbox / "pylockdir" / "pylock.toml"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(plan.pylock_bytes)
    else:
        target = sandbox / "pins.txt"
        target.write_text(plan.pins_text, encoding="utf-8", newline="\n")


def _parse_dependency(
    project: ProjectInfo,
    item: object,
    manifest_file: str,
    line_map: dict[str, int],
) -> tuple[base.RawFinding | None, bool] | None:
    if not isinstance(item, dict):
        return None
    if "skip_reason" in item:
        skip_reason = item.get("skip_reason")
        if not isinstance(skip_reason, str):
            return None
        if skip_reason.strip():
            return (None, True)
    name_raw = item.get("name")
    version_raw = item.get("version")
    vulns_raw = item.get("vulns")
    if not isinstance(name_raw, str) or not name_raw.strip():
        return None
    if not isinstance(version_raw, str) or not version_raw.strip():
        return None
    if not isinstance(vulns_raw, list):
        return None
    name = masking.sanitize_text(name_raw, max_len=200).strip()
    version = masking.sanitize_text(version_raw, max_len=200).strip()
    if not name or not version:
        return None

    vuln_ids: set[str] = set()
    fix_versions: set[str] = set()
    partial = False
    for vuln in vulns_raw:
        if not isinstance(vuln, dict):
            partial = True
            continue
        vuln_id_raw = vuln.get("id")
        if not isinstance(vuln_id_raw, str) or not vuln_id_raw.strip():
            partial = True
            continue
        vuln_id = masking.sanitize_text(vuln_id_raw, max_len=200).strip()
        if not vuln_id:
            partial = True
            continue
        vuln_ids.add(vuln_id)
        fix_raw = vuln.get("fix_versions")
        if fix_raw is None:
            continue
        if not isinstance(fix_raw, list):
            partial = True
            continue
        for fix_item in fix_raw:
            if not isinstance(fix_item, str):
                partial = True
                continue
            cleaned = masking.sanitize_text(fix_item, max_len=200).strip()
            if cleaned:
                fix_versions.add(cleaned)
            else:
                partial = True

    if not vuln_ids:
        return (None, partial)

    line = 1
    if manifest_file == "requirements.txt":
        mapped = line_map.get(_canonical_name(name_raw), 1)
        if not isinstance(mapped, int) or isinstance(mapped, bool) or mapped < 1:
            mapped = 1
        line = mapped
    snippet = base.read_snippet(project.root, manifest_file, line)
    metadata = {
        "package": name,
        "version": version,
        "vuln_ids": ", ".join(sorted(vuln_ids)),
        "fix_versions": ", ".join(sorted(fix_versions)) if fix_versions else "unknown",
    }
    try:
        finding = base.RawFinding(
            tool=TOOL_ID,
            rule=RULE_ID,
            file=manifest_file,
            line=line,
            snippet=snippet,
            metadata=metadata,
        )
    except (TypeError, ValueError):
        return None
    return (finding, partial)


def _parse_output(
    project: ProjectInfo,
    result: proc.ProcResult,
    version: str | None,
    manifest_file: str,
    line_map: dict[str, int],
) -> base.RunnerOutcome:
    invalid = False
    partial = False
    findings: list[base.RawFinding] = []
    dependencies: list[object] | None = None

    if not result.stdout.strip():
        invalid = True
    else:
        try:
            payload = json.loads(result.stdout)
        except (ValueError, TypeError):
            invalid = True
        else:
            if not isinstance(payload, dict):
                invalid = True
            else:
                raw_dependencies = payload.get("dependencies")
                if not isinstance(raw_dependencies, list):
                    invalid = True
                else:
                    dependencies = raw_dependencies

    if dependencies is not None:
        for item in dependencies:
            parsed = _parse_dependency(project, item, manifest_file, line_map)
            if parsed is None:
                partial = True
                continue
            finding, item_partial = parsed
            if item_partial:
                partial = True
            if finding is not None:
                findings.append(finding)

    if result.timed_out:
        return _failed(
            "timeout",
            "pip-audit did not finish in time.",
            version,
            findings,
        )
    if result.truncated:
        return _failed(
            "invalid_output",
            "pip-audit returned more output than VibeCheck can read safely.",
            version,
            findings,
        )
    if invalid:
        return _failed(
            "invalid_output",
            "pip-audit returned output that VibeCheck could not read.",
            version,
        )
    if result.returncode not in (0, 1):
        return _failed(
            "unexpected_exit",
            "pip-audit ended with an unexpected error.",
            version,
            findings,
        )
    if partial:
        return _failed(
            "partial_output",
            "pip-audit could not check every dependency, so this check is incomplete.",
            version,
            findings,
        )
    return base.RunnerOutcome(
        tool=TOOL_ID,
        status=CheckStatus.RAN,
        raw_findings=findings,
        version=version,
    )


def run(project: ProjectInfo, sandbox: Path, *, offline: bool) -> base.RunnerOutcome:
    """Preflight offline/manifest, resolve pip-audit, run it, and parse JSON."""
    if offline:
        return _skipped("offline", _OFFLINE_REASON)

    plan, skip_outcome = _preflight(project)
    if skip_outcome is not None:
        return skip_outcome
    if plan is None:
        return _failed(
            "tool_error",
            "VibeCheck could not prepare the dependency list safely.",
            None,
        )

    try:
        resolved = base.resolve_python_tool("pip_audit", "pip-audit", project.root)
    except Exception:
        resolved = None
    if resolved is None:
        return _skipped("tool_missing", _TOOL_MISSING_REASON)
    prefix, version = resolved

    sandbox_path = Path(sandbox)
    try:
        _prepare_sandbox_copy(plan, sandbox_path)
    except (OSError, ValueError):
        return _failed(
            "tool_error",
            "VibeCheck could not prepare the dependency list safely.",
            version,
        )

    if plan.kind == "pylock":
        command = [
            *prefix,
            "--locked",
            str(sandbox_path / "pylockdir"),
            "--format",
            "json",
            "--progress-spinner",
            "off",
            "--timeout",
            "15",
            "--cache-dir",
            str(sandbox_path / "pip-audit-cache"),
        ]
        manifest_file = "pylock.toml"
        line_map: dict[str, int] = {}
    else:
        command = [
            *prefix,
            "-r",
            str(sandbox_path / "pins.txt"),
            "--no-deps",
            "--disable-pip",
            "--format",
            "json",
            "--progress-spinner",
            "off",
            "--timeout",
            "15",
            "--cache-dir",
            str(sandbox_path / "pip-audit-cache"),
        ]
        manifest_file = "requirements.txt"
        line_map = plan.lines

    try:
        env = base.sandbox_env(sandbox_path)
        env["PIP_CONFIG_FILE"] = os.devnull
        env["PIP_NO_INPUT"] = "1"
        env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
        result = proc.run(command, cwd=sandbox_path, timeout=90, env=env)
    except (OSError, ValueError):
        return _failed(
            "tool_error",
            "pip-audit could not be started.",
            version,
        )
    except Exception:
        return _failed(
            "tool_error",
            "pip-audit could not be started.",
            version,
        )

    return _parse_output(project, result, version, manifest_file, line_map)
