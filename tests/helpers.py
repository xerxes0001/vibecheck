"""Shared helpers for VibeCheck tests.

This module is deliberately not named ``test_*`` so pytest never collects it.
It contains no real credentials: the synthetic fake values below are assembled
at runtime from fragments and are only ever written under ``tmp_path``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from functools import cache, lru_cache
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLES_DIR = REPO_ROOT / "samples"
EXPECTED_DIR = REPO_ROOT / "tests" / "expected"
VENV_BIN = REPO_ROOT / ".venv" / ("Scripts" if os.name == "nt" else "bin")
VENV_PYTHON = VENV_BIN / ("python.exe" if os.name == "nt" else "python")

# Synthetic fake values assembled at runtime (never real credentials).
FAKE_AWS_KEY = "AKIA" + "VIBETEST" + "FAKE" + "0001"
FAKE_DB_PASSWORD = "vibecheck-" + "demo-password-" + "123"
FAKE_GITHUB_TOKEN = "ghp_" + "FAKEVIBECHECK" + ("0" * 23)
FAKE_URL_PASSWORD = "fake-url-pass-" + "98765"
FAKE_URL_CRED = "https://demo" + "_user:" + FAKE_URL_PASSWORD + "@example.invalid/api"
FAKE_PEM_BODY = "FAKEPEMBODY" + "SECRET" + "1234567890"
FAKE_PEM_BLOCK = (
    "-----BEGIN " + "PRIVATE KEY-----\n" + FAKE_PEM_BODY + "\n-----END " + "PRIVATE KEY-----"
)

ALL_FAKE_SECRETS: tuple[str, ...] = (
    FAKE_AWS_KEY,
    FAKE_DB_PASSWORD,
    FAKE_GITHUB_TOKEN,
    FAKE_URL_PASSWORD,
    FAKE_URL_CRED,
    FAKE_PEM_BODY,
    FAKE_PEM_BLOCK,
)

# ---------------------------------------------------------------------------
# Tree snapshot / digest
# ---------------------------------------------------------------------------


def tree_snapshot(root: Path) -> tuple[str, ...]:
    """Return a deterministic snapshot of every entry under *root*.

    Includes hidden files/dirs, file contents, directory entries, symlink
    targets (never followed), modes and mtimes. Reading files may update atime,
    which is intentionally not part of the snapshot.
    """
    root = Path(root)
    entries: list[str] = []

    def record(rel: str, path: Path) -> None:
        try:
            info = os.lstat(path)
        except OSError as exc:
            entries.append(f"{rel}\t<lstat-error>\t{type(exc).__name__}")
            return
        mode = stat.S_IMODE(info.st_mode)
        mtime = info.st_mtime_ns
        if stat.S_ISLNK(info.st_mode):
            try:
                target = os.readlink(path)
            except OSError:
                target = "<unreadable-link>"
            entries.append(f"{rel}\tL\t{mode:o}\t{mtime}\t{target}")
        elif stat.S_ISDIR(info.st_mode):
            entries.append(f"{rel}\tD\t{mode:o}\t{mtime}")
        elif stat.S_ISREG(info.st_mode):
            try:
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
            except OSError as exc:
                digest = f"<read-error:{type(exc).__name__}>"
            entries.append(f"{rel}\tF\t{mode:o}\t{mtime}\t{info.st_size}\t{digest}")
        else:
            entries.append(f"{rel}\tS\t{mode:o}\t{mtime}\t{info.st_size}")

    def walk(directory: Path, rel_dir: str) -> None:
        try:
            children = sorted(directory.iterdir(), key=lambda child: child.name)
        except OSError as exc:
            entries.append(f"{rel_dir}\t<list-error>\t{type(exc).__name__}")
            return
        for child in children:
            rel = f"{rel_dir}/{child.name}" if rel_dir else child.name
            record(rel, child)
            if child.is_symlink():
                continue
            try:
                is_dir = child.is_dir()
            except OSError:
                is_dir = False
            if is_dir:
                walk(child, rel)

    record(".", root)
    walk(root, "")
    entries.sort()
    return tuple(entries)


def tree_digest(root: Path) -> str:
    """Return a SHA-256 digest of :func:`tree_snapshot`."""
    payload = "\n".join(tree_snapshot(root)).encode("utf-8", errors="surrogatepass")
    return hashlib.sha256(payload).hexdigest()


# ---------------------------------------------------------------------------
# Samples, environment and CLI invocation
# ---------------------------------------------------------------------------


def copy_sample(name: str, tmp_path: Path, dest_name: str | None = None) -> Path:
    """Copy ``samples/<name>`` into *tmp_path* and return the copy path."""
    source = SAMPLES_DIR / name
    if not source.is_dir():
        raise FileNotFoundError(f"Sample folder not found: {source}")
    destination = Path(tmp_path) / (dest_name or name)
    if destination.exists():
        shutil.rmtree(destination)
    shutil.copytree(source, destination, symlinks=True)
    return destination


def cli_python() -> str:
    """Return the virtualenv Python used for real CLI subprocess runs."""
    if VENV_PYTHON.is_file():
        return str(VENV_PYTHON)
    return sys.executable


def cli_env(
    *,
    prepend_path: Sequence[str | os.PathLike[str]] = (),
    extra: Mapping[str, str] | None = None,
    include_venv_bin: bool = True,
    inherit: bool = True,
) -> dict[str, str]:
    """Build an environment for running ``python -m vibecheck``."""
    env: dict[str, str] = dict(os.environ) if inherit else {}
    parts: list[str] = []
    for entry in prepend_path:
        text = os.fspath(entry)
        if text and text not in parts:
            parts.append(text)
    if include_venv_bin and VENV_BIN.is_dir():
        venv_text = os.fspath(VENV_BIN)
        if venv_text not in parts:
            parts.append(venv_text)
    if inherit:
        existing = env.get("PATH", "")
        for part in existing.split(os.pathsep):
            if part and part not in parts:
                parts.append(part)
    if parts:
        env["PATH"] = os.pathsep.join(parts)
    env["PYTHONIOENCODING"] = "utf-8"
    if extra:
        for key, value in extra.items():
            env[str(key)] = str(value)
    return env


def run_cli(
    args: Sequence[str],
    *,
    cwd: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
    timeout: float = 120.0,
) -> subprocess.CompletedProcess[str]:
    """Run ``<venv python> -m vibecheck <args>`` capturing UTF-8 output."""
    command = [cli_python(), "-m", "vibecheck", *[str(arg) for arg in args]]
    return subprocess.run(
        command,
        cwd=os.fspath(cwd) if cwd is not None else os.fspath(REPO_ROOT),
        env=dict(env) if env is not None else cli_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        shell=False,
        check=False,
    )


def collect_text_files(root: Path) -> dict[str, str]:
    """Read every regular file under *root* as UTF-8 text for leak checks."""
    found: dict[str, str] = {}
    root = Path(root)
    if not root.exists():
        return found
    for path in sorted(root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            found[path.relative_to(root).as_posix()] = path.read_text(
                encoding="utf-8", errors="replace"
            )
    return found


# ---------------------------------------------------------------------------
# Tool / network requirement gates
# ---------------------------------------------------------------------------


def _venv_bin_has(name: str) -> bool:
    candidate = VENV_BIN / (name + (".exe" if os.name == "nt" else ""))
    if candidate.is_file():
        return True
    search_path = os.pathsep.join([os.fspath(VENV_BIN), os.environ.get("PATH", "")])
    return shutil.which(name, path=search_path) is not None


@cache
def _pip_audit_available() -> bool:
    if _venv_bin_has("pip-audit"):
        return True
    python = cli_python()
    try:
        result = subprocess.run(
            [python, "-I", "-m", "pip_audit", "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
            shell=False,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0


def tool_available(name: str) -> bool:
    """Return True when a live scanner is available for e2e tests."""
    normalized = name.lower()
    if normalized in {"pip-audit", "pip_audit"}:
        return _pip_audit_available()
    if normalized in {"ruff", "bandit"}:
        return _venv_bin_has(normalized)
    return _venv_bin_has(normalized)


def require_tool(name: str, *, impact: str = "") -> None:
    """Skip when *name* is missing unless VIBECHECK_REQUIRE_TOOLS=1 (then fail)."""
    if tool_available(name):
        return
    suffix = f" ({impact})" if impact else ""
    if os.environ.get("VIBECHECK_REQUIRE_TOOLS") == "1":
        raise_failure(
            f"VIBECHECK_REQUIRE_TOOLS=1 but required scanner {name!r} is not available{suffix}."
        )
    skip_test(f"SKIPPED: {name} not installed{suffix} -> live checks using it not verified.")


def _probe_network() -> bool:
    try:
        with socket.create_connection(("pypi.org", 443), timeout=3.0):
            return True
    except OSError:
        return False


@lru_cache(maxsize=1)
def network_available() -> bool:
    """Return True when a basic outbound HTTPS connection to PyPI succeeds."""
    return _probe_network()


def require_network(purpose: str = "network-dependent checks") -> None:
    """Skip without network unless VIBECHECK_REQUIRE_NETWORK=1 (then fail)."""
    if network_available():
        return
    if os.environ.get("VIBECHECK_REQUIRE_NETWORK") == "1":
        raise_failure(f"VIBECHECK_REQUIRE_NETWORK=1 but the network is unavailable for {purpose}.")
    skip_test(
        f"SKIPPED: network unavailable (could not reach pypi.org:443) -> {purpose} not verified."
    )


def skip_test(reason: str) -> None:
    """Raise pytest's skip outcome without requiring pytest at import time."""
    import pytest

    pytest.skip(reason)


def raise_failure(message: str) -> None:
    """Raise pytest's failure outcome without requiring pytest at import time."""
    import pytest

    pytest.fail(message, pytrace=False)


# ---------------------------------------------------------------------------
# Fake subprocess / tool helpers
# ---------------------------------------------------------------------------


@dataclass
class RecordedCall:
    """One recorded ``vibecheck.proc.run`` invocation."""

    argv: list[str]
    kwargs: dict[str, Any]


class FakeProc:
    """Callable replacement for ``vibecheck.proc.run`` that never spawns tools."""

    def __init__(self, handler: Any) -> None:
        self.handler = handler
        self.calls: list[RecordedCall] = []

    def __call__(self, argv: Sequence[str], **kwargs: Any) -> Any:
        args = [str(item) for item in argv]
        self.calls.append(RecordedCall(argv=args, kwargs=dict(kwargs)))
        return self.handler(args, kwargs)


def proc_result(
    returncode: int = 0,
    stdout: str = "",
    stderr: str = "",
    *,
    timed_out: bool = False,
    truncated: bool = False,
) -> Any:
    """Create a real ``vibecheck.proc.ProcResult`` instance."""
    from vibecheck.proc import ProcResult

    return ProcResult(
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
        timed_out=timed_out,
        truncated=truncated,
    )


def argv_after(argv: Sequence[str], flag: str) -> str | None:
    """Return the value immediately after *flag* in *argv*, if present."""
    try:
        index = list(argv).index(flag)
    except ValueError:
        return None
    if index + 1 >= len(argv):
        return None
    return str(argv[index + 1])


def module_name_from_argv(argv: Sequence[str]) -> str | None:
    """Return the ``-m`` module name from *argv* when present."""
    items = list(argv)
    if "-m" not in items:
        return None
    index = items.index("-m")
    if index + 1 >= len(items):
        return None
    return str(items[index + 1])


def write_script(path: Path, text: str, *, executable: bool = True) -> Path:
    """Write a small text file, optionally making it executable on POSIX."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    if executable and os.name != "nt":
        path.chmod(0o755)
    return path


# ---------------------------------------------------------------------------
# Expected-manifest helpers
# ---------------------------------------------------------------------------


def load_expected(sample: str) -> dict[str, Any]:
    """Load ``tests/expected/<sample>.json``."""
    path = EXPECTED_DIR / f"{sample}.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise AssertionError(f"Expected manifest is not an object: {path}")
    return data


def located_line(sample_root: Path, fault: Mapping[str, Any]) -> int:
    """Resolve a fault's marker or explicit locator to a 1-based line number."""
    locate = fault.get("locate")
    if isinstance(locate, Mapping):
        file_line = locate.get("file_line")
        if isinstance(file_line, int) and not isinstance(file_line, bool) and file_line >= 1:
            return file_line
    marker = fault.get("marker")
    rel_file = fault.get("file")
    if not isinstance(marker, str) or not isinstance(rel_file, str):
        raise AssertionError(f"Fault {fault.get('id')!r} has neither marker nor locator")
    path = Path(sample_root) / rel_file
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    matches = [index for index, line in enumerate(lines, start=1) if marker in line]
    if len(matches) != 1:
        raise AssertionError(
            f"Fault {fault.get('id')!r}: marker {marker!r} found at lines {matches} in {rel_file}"
        )
    return matches[0]


def phase_faults(
    manifest: Mapping[str, Any], phase: int, *, offline: bool = False
) -> list[dict[str, Any]]:
    """Select manifest faults whose checks exist in *phase*.

    Per ``tests/expected/schema.md``: phase-scoped tests select faults where
    ``phase_introduced == N`` or ``N`` is in ``caught_by_phases``. Offline runs
    drop faults explicitly marked ``requires_network``.
    """
    selected: list[dict[str, Any]] = []
    for raw in manifest.get("faults", []):
        if not isinstance(raw, dict):
            continue
        caught = raw.get("caught_by_phases") or []
        if raw.get("phase_introduced") == phase or phase in caught:
            if offline and raw.get("requires_network") is True:
                continue
            selected.append(raw)
    return selected


def fault_finding_matches(
    finding: Mapping[str, Any],
    fault: Mapping[str, Any],
    sample_root: Path,
    *,
    check_confidence: bool = True,
) -> bool:
    """Return True when *finding* satisfies one ``any_of`` entry for *fault*."""
    expected_line = located_line(sample_root, fault)
    window = fault.get("line_window", 0)
    if not isinstance(window, int) or isinstance(window, bool) or window < 0:
        window = 0
    file_name = fault.get("file")
    finding_file = finding.get("file")
    if not isinstance(file_name, str) or finding_file != file_name:
        return False
    line = finding.get("line")
    if not isinstance(line, int) or isinstance(line, bool):
        return False
    if abs(line - expected_line) > window:
        return False
    finding_rule = finding.get("rule")
    sources = finding.get("sources")
    source_list = sources if isinstance(sources, list) else []
    for alt in fault.get("any_of", []):
        if not isinstance(alt, Mapping):
            continue
        rule = alt.get("rule")
        if not isinstance(rule, str):
            continue
        if finding_rule != rule and rule not in source_list:
            continue
        priority = alt.get("priority")
        if isinstance(priority, str) and finding.get("severity") != priority:
            continue
        confidence = alt.get("confidence")
        if check_confidence and isinstance(confidence, str):
            if finding.get("confidence") != confidence:
                continue
        return True
    return False


def assert_fault_caught(
    payload: Mapping[str, Any],
    sample_root: Path,
    fault: Mapping[str, Any],
    *,
    check_confidence: bool = True,
) -> Mapping[str, Any]:
    """Assert at least one finding in *payload* matches *fault* and return it."""
    findings = payload.get("findings")
    if not isinstance(findings, list):
        raise AssertionError("Report payload has no findings list")
    for finding in findings:
        if isinstance(finding, Mapping) and fault_finding_matches(
            finding, fault, sample_root, check_confidence=check_confidence
        ):
            return finding
    summary = [
        (f.get("rule"), f.get("file"), f.get("line"), f.get("severity"), f.get("confidence"))
        for f in findings
        if isinstance(f, Mapping)
    ]
    raise AssertionError(
        f"Expected fault {fault.get('id')} ({fault.get('planted')}) not caught; "
        f"findings={summary!r}"
    )


# ---------------------------------------------------------------------------
# Report honesty and secret leak helpers
# ---------------------------------------------------------------------------

_NO_PROBLEMS_RE = re.compile(r"no problems", re.IGNORECASE)
_ALL_CLEAN_RE = re.compile(r"\ball\s+clean\b", re.IGNORECASE)


def assert_no_unqualified_clean_claim(text: str, *, incomplete: bool = True) -> None:
    """Assert *text* never claims everything is clean when checks did not run."""
    if _ALL_CLEAN_RE.search(text):
        raise AssertionError("Report must never say 'all clean'")
    lowered = text.lower()
    for match in _NO_PROBLEMS_RE.finditer(lowered):
        start = max(lowered.rfind(".", 0, match.start()), lowered.rfind("\n", 0, match.start()))
        ends = [
            pos
            for pos in (
                lowered.find(".", match.end()),
                lowered.find("\n", match.end()),
                lowered.find("—", match.start()),
                lowered.find(";", match.end()),
            )
            if pos != -1
        ]
        end = min(ends) if ends else len(lowered)
        sentence = lowered[start + 1 : end]
        qualified = any(
            phrase in sentence
            for phrase in (
                "checks that ran",
                "did not run",
                "not all checks",
                "not every check",
                "areas were not checked",
            )
        )
        if not qualified:
            raise AssertionError(f"Unqualified 'no problems' claim: {sentence!r}")


def assert_secrets_absent(label: str, text: str, secrets: Iterable[str] = ALL_FAKE_SECRETS) -> None:
    """Assert no synthetic fake secret appears in *text*."""
    for secret in secrets:
        if secret and secret in text:
            raise AssertionError(f"Fake secret leaked into {label}: {secret!r}")
