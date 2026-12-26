"""Tool detection and doctor rendering for VibeCheck.

Detection is read-only and offline: it runs only small version commands via
:mod:`vibecheck.proc` with a scrubbed environment and a 3-second timeout per
probe, never installs anything, never loads project configs, never contacts the
network and never starts Ollama. A missing or broken tool is reported as a
row, never raised.

Every probe runs through :func:`vibecheck.proc.run` with its default neutral
temporary working directory, so no probe can inherit or load anything from the
caller's current directory. Python-module probes additionally pass the
isolated interpreter flag ``-I`` (which drops the cwd/script directory from
``sys.path`` and ignores ``PYTHON*`` variables). Phase 2 scan runners must
preserve both ``-I`` and a neutral/trusted working directory whenever they
invoke Python tools.
"""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from . import __version__, proc

ToolKind = Literal["scanner", "runtime", "optional"]

TESTED_RUFF = "0.17.8"
TESTED_BANDIT = "1.9.4"
TESTED_PIP_AUDIT = "2.10.1"
TESTED_ESLINT = "10.17.0"
TESTED_NPM = "11.19.0"
TESTED_SEMGREP = "1.190.0"
TESTED_GITLEAKS = "8.30.1"
NODE_SUPPORTED_RANGE = "^20.19 || ^22.13 || >=24"
TESTED_NODE = "24.x (v24.21.0)"

_PROBE_TIMEOUT_SECONDS = 3.0
_PROBE_OUTPUT_BYTES = 64 * 1024
_VERSION_MAX_CHARS = 80
_SHIM_SUFFIXES = frozenset({".cmd", ".bat"})
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]+")
_SEMVER_RE = re.compile(r"\d+\.\d+(?:\.\d+)*")

HINT_OLLAMA = (
    "Optional: install Ollama from https://ollama.com for plainer explanations (not required)"
)


@dataclass(frozen=True)
class ToolInfo:
    """One row of tool status shown by ``vibecheck doctor``."""

    name: str
    kind: ToolKind
    installed: bool
    version: str | None
    path: str | None
    hint: str
    note: str = ""

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable representation of this row."""
        return {
            "name": self.name,
            "kind": self.kind,
            "installed": self.installed,
            "version": self.version,
            "path": self.path,
            "hint": self.hint,
            "note": self.note,
        }


# ---------------------------------------------------------------------------
# Small parsing and probe helpers


def _clean_text(output: str) -> str | None:
    """Return the first non-empty line, control chars stripped, bounded."""
    for raw_line in output.splitlines():
        line = " ".join(_CONTROL_RE.sub(" ", raw_line).split())
        if line:
            return line[:_VERSION_MAX_CHARS]
    return None


def _extract_version(cleaned: str | None) -> str | None:
    if not cleaned:
        return None
    match = _SEMVER_RE.search(cleaned)
    return match.group(0) if match else None


def _normalize_version(output: str) -> str | None:
    """Return ``X.Y.Z`` parsed from the first output line, else that line."""
    cleaned = _clean_text(output)
    if cleaned is None:
        return None
    return _extract_version(cleaned) or cleaned


def _version_tuple(version: str | None) -> tuple[int, ...] | None:
    if not version:
        return None
    match = _SEMVER_RE.search(version)
    if match is None:
        return None
    try:
        return tuple(int(part) for part in match.group(0).split("."))
    except ValueError:
        return None


def _versions_equal(left: str | None, right: str | None) -> bool:
    a, b = _version_tuple(left), _version_tuple(right)
    if a is None or b is None:
        return False
    width = max(len(a), len(b))
    return a + (0,) * (width - len(a)) == b + (0,) * (width - len(b))


def _node_version_supported(version: str | None) -> bool:
    """True when *version* satisfies ESLint's ``^20.19 || ^22.13 || >=24``."""
    parts = _version_tuple(version)
    if parts is None or len(parts) < 2:
        return False
    major, minor = parts[0], parts[1]
    if major >= 24:
        return True
    if major == 22 and minor >= 13:
        return True
    if major == 20 and minor >= 19:
        return True
    return False


def _probe_version(argv: Sequence[str], env: Mapping[str, str]) -> str | None:
    """Run a version command; return a normalized version or None on failure.

    No ``cwd`` is passed, so :func:`vibecheck.proc.run` executes the probe in a
    fresh neutral temporary directory instead of the caller's current folder.
    """
    try:
        result = proc.run(
            argv,
            timeout=_PROBE_TIMEOUT_SECONDS,
            env=env,
            max_output_bytes=_PROBE_OUTPUT_BYTES,
        )
    except (OSError, ValueError):
        return None
    if result.timed_out or result.returncode != 0:
        return None
    output = result.stdout if result.stdout.strip() else result.stderr
    return _normalize_version(output)


def _env_path(env: Mapping[str, str]) -> str:
    if "PATH" in env:
        return env["PATH"]
    if os.name == "nt":
        for key, value in env.items():
            if key.upper() == "PATH":
                return value
    return ""


def _find_on_path(name: str, env: Mapping[str, str]) -> Path | None:
    """Resolve an executable on the scrubbed PATH, rejecting .cmd/.bat shims.

    Unresolvable entries (for example symlink loops) are treated as missing.
    """
    try:
        found = shutil.which(name, path=_env_path(env))
    except (OSError, RuntimeError):
        return None
    if not found:
        return None
    candidate = Path(found)
    if candidate.suffix.lower() in _SHIM_SUFFIXES:
        return None
    try:
        resolved = candidate.resolve()
        resolved_is_file = _is_file(resolved)
    except (OSError, RuntimeError):
        return None
    if resolved.suffix.lower() in _SHIM_SUFFIXES or not resolved_is_file:
        return None
    try:
        return candidate if candidate.is_absolute() else Path(os.path.abspath(candidate))
    except (OSError, RuntimeError):
        return None


_MODULE_CHECK_CODE = (
    "import importlib.util, sys\n"
    "try:\n"
    "    sys.exit(0 if importlib.util.find_spec(sys.argv[1]) is not None else 1)\n"
    "except Exception:\n"
    "    sys.exit(1)\n"
)


def _module_available(module: str, env: Mapping[str, str]) -> bool:
    """Return True only when *module* is importable by the isolated interpreter.

    Runs ``python -I -c`` through :func:`vibecheck.proc.run` (neutral temporary
    cwd, scrubbed env, timeout and output cap). The ``-I`` flag drops the
    current directory and ``PYTHON*`` variables from ``sys.path``, and the
    neutral cwd means a cwd-local ``<module>.py`` can never satisfy this check.
    """
    if not sys.executable:
        return False
    try:
        result = proc.run(
            [sys.executable, "-I", "-c", _MODULE_CHECK_CODE, module],
            timeout=_PROBE_TIMEOUT_SECONDS,
            env=env,
            max_output_bytes=_PROBE_OUTPUT_BYTES,
        )
    except (OSError, ValueError):
        return False
    return result.returncode == 0 and not result.timed_out


def _is_file(path: Path) -> bool:
    try:
        return path.is_file()
    except (OSError, RuntimeError):
        return False


def _is_dir(path: Path) -> bool:
    try:
        return path.is_dir()
    except (OSError, RuntimeError):
        return False


def _exists(path: Path) -> bool:
    try:
        return path.exists()
    except (OSError, RuntimeError):
        return False


def _version_note(tested: str, version: str | None, probe_failed: bool) -> str:
    if probe_failed:
        return f"Version probe failed; reinstall the tested version ({tested})."
    if version is None:
        return f"Tested version: {tested}; installed version could not be determined."
    if not _versions_equal(version, tested):
        return f"Installed version {version} differs from the tested version ({tested})."
    return f"Tested version: {tested}."


def _join_notes(*parts: str) -> str:
    return " ".join(part.strip() for part in parts if part and part.strip())


# ---------------------------------------------------------------------------
# Python scanners: Ruff, Bandit, pip-audit, Semgrep


def _probe_ruff(env: Mapping[str, str]) -> ToolInfo:
    hint = (
        f"Install Ruff {TESTED_RUFF} (e.g. `python -m pip install ruff=={TESTED_RUFF}` "
        "in the same Python as VibeCheck) and make sure `ruff` is on PATH."
    )
    exe = _find_on_path("ruff", env)
    if exe is None:
        return ToolInfo(
            "Ruff", "scanner", False, None, None, hint, f"Tested version: {TESTED_RUFF}."
        )
    version = _probe_version([str(exe), "--version"], env)
    note = _version_note(TESTED_RUFF, version, probe_failed=version is None)
    return ToolInfo("Ruff", "scanner", True, version, str(exe), hint, note)


def _probe_python_tool(
    *,
    name: str,
    module: str,
    executable_name: str,
    tested: str,
    hint: str,
    env: Mapping[str, str],
    extra_note: str = "",
) -> ToolInfo:
    argv: list[str] | None = None
    display_path: str | None = None
    # Mandatory isolation for Python tools: ``-I`` (ignore cwd/script dir and
    # PYTHON* env) plus proc.run's neutral temporary cwd. Never drop either in
    # Phase 2 runners that invoke ``python -I -m <tool>``.
    if sys.executable and _module_available(module, env):
        argv = [sys.executable, "-I", "-m", module, "--version"]
        display_path = f"{sys.executable} -I -m {module}"
    else:
        exe = _find_on_path(executable_name, env)
        if exe is not None:
            argv = [str(exe), "--version"]
            display_path = str(exe)
    if argv is None or display_path is None:
        base = f"Tested version: {tested}."
        return ToolInfo(name, "scanner", False, None, None, hint, _join_notes(base, extra_note))
    version = _probe_version(argv, env)
    note = _join_notes(_version_note(tested, version, probe_failed=version is None), extra_note)
    return ToolInfo(name, "scanner", True, version, display_path, hint, note)


def _probe_bandit(env: Mapping[str, str]) -> ToolInfo:
    hint = (
        f"Install Bandit {TESTED_BANDIT} in the same Python as VibeCheck: "
        f"`python -m pip install bandit=={TESTED_BANDIT}`."
    )
    return _probe_python_tool(
        name="Bandit",
        module="bandit",
        executable_name="bandit",
        tested=TESTED_BANDIT,
        hint=hint,
        env=env,
        extra_note="Offline-capable: runs locally.",
    )


def _probe_pip_audit(env: Mapping[str, str]) -> ToolInfo:
    hint = (
        f"Install pip-audit {TESTED_PIP_AUDIT} in the same Python as VibeCheck: "
        f"`python -m pip install pip-audit=={TESTED_PIP_AUDIT}`."
    )
    return _probe_python_tool(
        name="pip-audit",
        module="pip_audit",
        executable_name="pip-audit",
        tested=TESTED_PIP_AUDIT,
        hint=hint,
        env=env,
        extra_note=(
            "Online check: sends package names and versions to PyPI; skipped with --offline."
        ),
    )


def _semgrep_platform_note() -> str:
    base = (
        "Platform: Windows support is beta (win_amd64 only; no Windows ARM64); "
        "Intel macOS is unsupported."
    )
    system = platform.system().lower()
    machine = platform.machine().lower()
    if system == "windows" and machine in {"arm64", "aarch64"}:
        return f"{base} This machine (Windows ARM64) is not supported."
    if system == "darwin" and machine in {"x86_64", "amd64"}:
        return f"{base} This machine (Intel macOS) is not supported."
    return base


def _probe_semgrep(env: Mapping[str, str]) -> ToolInfo:
    hint = (
        f"Install Semgrep {TESTED_SEMGREP} in the same Python as VibeCheck: "
        f"`python -m pip install semgrep=={TESTED_SEMGREP}`."
    )
    return _probe_python_tool(
        name="Semgrep",
        module="semgrep",
        executable_name="semgrep",
        tested=TESTED_SEMGREP,
        hint=hint,
        env=env,
        extra_note=f"Offline with bundled local rules only. {_semgrep_platform_note()}",
    )


def _probe_gitleaks(env: Mapping[str, str]) -> ToolInfo:
    hint = (
        f"Install Gitleaks {TESTED_GITLEAKS} from https://github.com/gitleaks/gitleaks/"
        f"releases (version v{TESTED_GITLEAKS}, verify checksums) and put `gitleaks` on PATH."
    )
    exe = _find_on_path("gitleaks", env)
    if exe is None:
        return ToolInfo(
            "Gitleaks",
            "scanner",
            False,
            None,
            None,
            hint,
            _join_notes(
                f"Tested version: {TESTED_GITLEAKS}.",
                "Offline-capable: runs locally on a filtered staged copy.",
            ),
        )
    # Verified CLI at v8.30.1: the version subcommand is `gitleaks version`.
    version = _probe_version([str(exe), "version"], env)
    note = _join_notes(
        _version_note(TESTED_GITLEAKS, version, probe_failed=version is None),
        "Offline-capable: runs locally on a filtered staged copy.",
        "Upstream is security-patch-only (feature-complete); evaluate its successor after v0.1.0.",
    )
    return ToolInfo("Gitleaks", "scanner", True, version, str(exe), hint, note)


# ---------------------------------------------------------------------------
# Runtime prerequisites: Node.js, npm, bundled ESLint harness


def _probe_node(node_exe: Path | None, env: Mapping[str, str]) -> ToolInfo:
    hint = (
        f"Install Node.js LTS (supported: {NODE_SUPPORTED_RANGE}; tested: "
        f"{TESTED_NODE}) from https://nodejs.org and reopen your terminal."
    )
    if node_exe is None:
        note = (
            f"Needed for ESLint and npm audit. Supported range (ESLint {TESTED_ESLINT}): "
            f"{NODE_SUPPORTED_RANGE}; tested with Node {TESTED_NODE}."
        )
        return ToolInfo("Node.js", "runtime", False, None, None, hint, note)
    version = _probe_version([str(node_exe), "--version"], env)
    if version is None:
        note = (
            "Found Node.js but `node --version` failed; version could not be verified. "
            f"Requires {NODE_SUPPORTED_RANGE} (tested with Node {TESTED_NODE})."
        )
        return ToolInfo("Node.js", "runtime", True, None, str(node_exe), hint, note)
    node_parts = _version_tuple(version)
    if node_parts is None or len(node_parts) < 2:
        note = (
            f"Could not compare Node.js version {version!r} with the supported range "
            f"{NODE_SUPPORTED_RANGE} (tested with Node {TESTED_NODE})."
        )
        return ToolInfo("Node.js", "runtime", True, version, str(node_exe), hint, note)
    if _node_version_supported(version):
        note = (
            f"Supported for ESLint {TESTED_ESLINT} ({NODE_SUPPORTED_RANGE}); "
            f"tested with Node {TESTED_NODE}."
        )
    else:
        note = (
            f"Unsupported by ESLint {TESTED_ESLINT}: requires {NODE_SUPPORTED_RANGE} "
            f"(tested with Node {TESTED_NODE}). Update to Node.js LTS."
        )
    return ToolInfo("Node.js", "runtime", True, version, str(node_exe), hint, note)


def _resolve_npm_cli(node_exe: Path | None, env: Mapping[str, str]) -> Path | None:
    """Resolve npm's JS entrypoint, never an npm.cmd/npm.bat shim."""
    npm_on_path = _find_on_path("npm", env)
    if npm_on_path is not None:
        try:
            resolved = npm_on_path.resolve()
        except (OSError, RuntimeError):
            resolved = npm_on_path
        if resolved.name.lower() == "npm-cli.js" and _is_file(resolved):
            return resolved
        if npm_on_path.name.lower() == "npm-cli.js" and _is_file(npm_on_path):
            try:
                return npm_on_path.resolve()
            except (OSError, RuntimeError):
                return npm_on_path
    if node_exe is None:
        return None
    try:
        node_dir = node_exe.resolve().parent
    except (OSError, RuntimeError):
        node_dir = node_exe.parent
    win_candidate = node_dir / "node_modules" / "npm" / "bin" / "npm-cli.js"
    posix_candidate = node_dir.parent / "lib" / "node_modules" / "npm" / "bin" / "npm-cli.js"
    candidates = (
        (win_candidate, posix_candidate) if os.name == "nt" else (posix_candidate, win_candidate)
    )
    for candidate in candidates:
        if _is_file(candidate):
            try:
                return candidate.resolve()
            except (OSError, RuntimeError):
                return candidate
    return None


def _npm_note_for_version(version: str | None) -> str:
    if version is None:
        return (
            "Found npm-cli.js but `node npm-cli.js --version` failed; npm may be broken. "
            f"Tested with npm {TESTED_NPM} (11.x); npm 12.x is untested."
        )
    parts = _version_tuple(version)
    major = parts[0] if parts else None
    if major == 11:
        return f"Tested with npm {TESTED_NPM} (11.x); npm 12.x is untested."
    if major == 12:
        return (
            "npm 12.x is untested (verified on npm 11.19.0 / 11.x); use npm 11.x "
            "bundled with Node.js LTS if npm audit misbehaves."
        )
    if major is not None:
        return (
            f"npm {version} is untested; verified with npm {TESTED_NPM} (11.x); "
            "npm 12.x is untested."
        )
    return (
        f"Could not compare npm version {version!r} with tested npm {TESTED_NPM} "
        "(11.x); npm 12.x is untested."
    )


def _probe_npm(npm_cli: Path | None, node_exe: Path | None, env: Mapping[str, str]) -> ToolInfo:
    hint = "Install Node.js LTS from https://nodejs.org; npm is bundled with Node.js."
    if node_exe is None or npm_cli is None:
        reasons: list[str] = []
        if node_exe is None:
            reasons.append("Node.js was not found on PATH")
        if npm_cli is None:
            reasons.append("npm-cli.js was not found next to the Node.js install")
        note = _join_notes(
            f"npm ships with Node.js ({'; '.join(reasons)}).",
            f"Tested with npm {TESTED_NPM} (11.x); npm 12.x is untested.",
        )
        return ToolInfo("npm", "runtime", False, None, None, hint, note)
    version = _probe_version([str(node_exe), str(npm_cli), "--version"], env)
    note = _npm_note_for_version(version)
    return ToolInfo("npm", "runtime", True, version, str(npm_cli), hint, note)


def _resolve_harness_dir() -> tuple[Path, bool]:
    override = os.environ.get("VIBECHECK_ESLINT_HARNESS")
    if override is not None and override.strip():
        raw = override.strip()
        try:
            return Path(raw).expanduser().resolve(strict=False), True
        except (OSError, RuntimeError):
            return Path(os.path.abspath(raw)), True
    try:
        return Path(__file__).resolve().parent / "js_harness", False
    except (OSError, RuntimeError):
        return Path(os.path.abspath(__file__)).parent / "js_harness", False


def _probe_eslint(
    node_exe: Path | None,
    node_info: ToolInfo,
    env: Mapping[str, str],
) -> ToolInfo:
    harness_dir, is_override = _resolve_harness_dir()
    eslint_js = harness_dir / "node_modules" / "eslint" / "bin" / "eslint.js"
    config_js = harness_dir / "eslint.config.mjs"
    install_cmd = f'npm ci --prefix "{harness_dir}" --ignore-scripts'
    hint = (
        "ESLint runs from VibeCheck's own bundled harness (package data added in "
        f"Phase 5), not your project's ESLint. Install Node.js LTS, then run: {install_cmd}"
    )
    notes: list[str] = [f"Tested version: {TESTED_ESLINT}."]

    if is_override and not _is_dir(harness_dir):
        notes.append(
            f"VIBECHECK_ESLINT_HARNESS points to a directory that does not exist: {harness_dir}."
        )
    elif not is_override and not _exists(harness_dir):
        notes.append(
            "ESLint harness is not installed yet (VibeCheck-owned package data, added in Phase 5)."
        )
    else:
        if not _is_file(eslint_js):
            notes.append(
                "Harness directory exists but node_modules/eslint/bin/eslint.js is "
                "missing; run the npm ci command from the hint."
            )
        if not _is_file(config_js):
            notes.append("Harness eslint.config.mjs is missing.")

    if node_exe is None:
        notes.append("Node.js was not found on PATH.")
    elif node_info.installed and node_info.version is None:
        notes.append(
            f"Node.js version could not be verified (ESLint needs {NODE_SUPPORTED_RANGE})."
        )
    elif node_info.installed and not _node_version_supported(node_info.version):
        notes.append(
            f"Node.js {node_info.version} is outside ESLint's supported range "
            f"({NODE_SUPPORTED_RANGE})."
        )

    files_ready = _is_file(eslint_js) and _is_file(config_js)
    if node_exe is None or not files_ready:
        return ToolInfo("ESLint", "scanner", False, None, None, hint, _join_notes(*notes))

    version = _probe_version([str(node_exe), str(eslint_js), "--version"], env)
    if version is None:
        notes.append(
            "Found the harness files, but `node eslint.js --version` failed; "
            "reinstall the harness with the npm ci command from the hint."
        )
        return ToolInfo("ESLint", "scanner", False, None, None, hint, _join_notes(*notes))

    if not _versions_equal(version, TESTED_ESLINT):
        notes.append(
            f"Installed ESLint {version} differs from the tested version ({TESTED_ESLINT})."
        )
    notes.append("Runs from VibeCheck's own bundled harness.")
    return ToolInfo("ESLint", "scanner", True, version, str(eslint_js), hint, _join_notes(*notes))


def _probe_npm_audit(npm_info: ToolInfo, node_exe: Path | None) -> ToolInfo:
    hint = (
        "Install Node.js LTS from https://nodejs.org (npm audit ships with npm); "
        "npm audit also needs a package-lock.json or npm-shrinkwrap.json in the project."
    )
    base_note = (
        f"Tested with npm {TESTED_NPM} (11.x); npm 12.x is untested. "
        "Online check: sends dependency metadata to the npm registry; needs a "
        "package-lock.json or npm-shrinkwrap.json; skipped with --offline."
    )
    installed = node_exe is not None and npm_info.installed and npm_info.path is not None
    if not installed:
        return ToolInfo("npm audit", "scanner", False, None, None, hint, base_note)
    notes = [base_note]
    npm_parts = _version_tuple(npm_info.version)
    if npm_info.version is None:
        notes.insert(0, "Found npm-cli.js but its version probe failed; npm audit may not work.")
    elif npm_parts is not None and npm_parts[0] == 12:
        notes.insert(0, "npm 12.x is untested; prefer npm 11.x bundled with Node.js LTS.")
    return ToolInfo(
        "npm audit", "scanner", True, npm_info.version, npm_info.path, hint, _join_notes(*notes)
    )


# ---------------------------------------------------------------------------
# Optional: Ollama


def _probe_ollama(env: Mapping[str, str]) -> ToolInfo:
    note = (
        "Optional; server is probed on loopback at scan time; doctor never starts "
        "or contacts Ollama."
    )
    exe = _find_on_path("ollama", env)
    if exe is None:
        return ToolInfo("Ollama", "optional", False, None, None, HINT_OLLAMA, note)
    version = _probe_version([str(exe), "--version"], env)
    if version is None:
        note = "Found Ollama but `ollama --version` failed (version unknown). " + note
    return ToolInfo("Ollama", "optional", True, version, str(exe), HINT_OLLAMA, note)


# ---------------------------------------------------------------------------
# Public API


def _safe_probe(
    name: str,
    kind: ToolKind,
    probe: Callable[[], ToolInfo],
    hint: str,
) -> ToolInfo:
    try:
        return probe()
    except Exception as exc:  # never let one broken tool crash doctor
        return ToolInfo(
            name=name,
            kind=kind,
            installed=False,
            version=None,
            path=None,
            hint=hint,
            note=f"Detection failed unexpectedly ({type(exc).__name__}).",
        )


def collect_tools() -> list[ToolInfo]:
    """Probe every tool and return rows in doctor display order.

    Order: Ruff, Bandit, pip-audit, ESLint, npm audit, Semgrep, Gitleaks, then
    Node.js, npm, and optional Ollama. Missing or broken tools never raise.
    """
    env = proc.scrubbed_env()
    try:
        node_exe = _find_on_path("node", env)
    except Exception:
        node_exe = None
    node_info = _safe_probe(
        "Node.js",
        "runtime",
        lambda: _probe_node(node_exe, env),
        "Install Node.js LTS from https://nodejs.org and reopen your terminal.",
    )
    try:
        npm_cli = _resolve_npm_cli(node_exe, env)
    except Exception:
        npm_cli = None
    npm_info = _safe_probe(
        "npm",
        "runtime",
        lambda: _probe_npm(npm_cli, node_exe, env),
        "Install Node.js LTS from https://nodejs.org; npm is bundled with Node.js.",
    )
    return [
        _safe_probe(
            "Ruff", "scanner", lambda: _probe_ruff(env), "Install Ruff 0.17.8 and put it on PATH."
        ),
        _safe_probe(
            "Bandit",
            "scanner",
            lambda: _probe_bandit(env),
            "Install Bandit 1.9.4 in the same Python as VibeCheck.",
        ),
        _safe_probe(
            "pip-audit",
            "scanner",
            lambda: _probe_pip_audit(env),
            "Install pip-audit 2.10.1 in the same Python as VibeCheck.",
        ),
        _safe_probe(
            "ESLint",
            "scanner",
            lambda: _probe_eslint(node_exe, node_info, env),
            "Install Node.js LTS, then install VibeCheck's bundled ESLint harness "
            "with npm ci --ignore-scripts.",
        ),
        _safe_probe(
            "npm audit",
            "scanner",
            lambda: _probe_npm_audit(npm_info, node_exe),
            "Install Node.js LTS from https://nodejs.org (includes npm audit).",
        ),
        _safe_probe(
            "Semgrep",
            "scanner",
            lambda: _probe_semgrep(env),
            "Install Semgrep 1.190.0 in the same Python as VibeCheck.",
        ),
        _safe_probe(
            "Gitleaks",
            "scanner",
            lambda: _probe_gitleaks(env),
            "Install Gitleaks 8.30.1 from its official GitHub releases and put it on PATH.",
        ),
        node_info,
        npm_info,
        _safe_probe("Ollama", "optional", lambda: _probe_ollama(env), HINT_OLLAMA),
    ]


_SECTION_BY_KIND: tuple[tuple[ToolKind, str], ...] = (
    ("scanner", "Scanners"),
    ("runtime", "Runtime prerequisites"),
    ("optional", "Optional"),
)


def _render_text(tools: Sequence[ToolInfo]) -> str:
    lines = [f"VibeCheck {__version__} - doctor", ""]
    for kind, title in _SECTION_BY_KIND:
        rows = [tool for tool in tools if tool.kind == kind]
        if not rows:
            continue
        lines.append(title)
        name_width = max(len(tool.name) for tool in rows)
        for tool in rows:
            status = "installed" if tool.installed else "missing"
            version = tool.version if tool.version is not None else "-"
            path = tool.path if tool.path is not None else "-"
            lines.append(
                f"  {tool.name.ljust(name_width)}  {status:<9}  version: {version}  path: {path}"
            )
            lines.append(f"  {' ' * name_width}  hint: {tool.hint}")
            if tool.note:
                lines.append(f"  {' ' * name_width}  note: {tool.note}")
        lines.append("")
    lines.extend(
        [
            "Tested versions: "
            f"Ruff {TESTED_RUFF}, Bandit {TESTED_BANDIT}, pip-audit {TESTED_PIP_AUDIT}, "
            f"ESLint {TESTED_ESLINT}, npm {TESTED_NPM} (11.x), Semgrep {TESTED_SEMGREP}, "
            f"Gitleaks {TESTED_GITLEAKS}; Node.js {NODE_SUPPORTED_RANGE} (tested {TESTED_NODE}).",
            "Doctor is read-only: it never installs tools, reads project configs, contacts "
            "the network, or starts Ollama. Missing tools make scans skip checks; doctor "
            "still exits 0.",
        ]
    )
    return "\n".join(lines) + "\n"


def run_doctor(as_json: bool = False) -> str:
    """Render the doctor report as JSON (``as_json=True``) or aligned text."""
    tools = collect_tools()
    if as_json:
        payload = {
            "vibecheck_version": __version__,
            "tools": [tool.to_dict() for tool in tools],
        }
        return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    return _render_text(tools)
