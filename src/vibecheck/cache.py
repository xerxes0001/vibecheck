"""Content-hash cache stored in the OS user cache directory.

The cache holds only a versioned key, a redacted serialized result, a finding
count, and a creation time. No target path, source text, secret, or absolute
root is ever written, and nothing is ever stored inside the scanned folder by
default.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import sys
import threading
import time
from collections.abc import Iterable, Mapping
from pathlib import Path

from vibecheck.config import VibeCheckConfig
from vibecheck.models import (
    Finding,
    ScannerState,
    finding_from_dict,
    model_to_dict,
)

CACHE_VERSION = "cache-v1"
CACHE_TTL_SECONDS = 7 * 24 * 60 * 60


def config_digest(config: VibeCheckConfig) -> str:
    """Stable digest of the configuration that can change scan results."""
    payload = {
        "schema_version": config.schema_version,
        "offline": config.offline,
        "include": list(config.include),
        "exclude": list(config.exclude),
        "disabled_rules": sorted(config.disabled_rules),
        "rule_overrides": {
            key: {
                "enabled": override.enabled,
                "severity": override.severity.value if override.severity else None,
                "confidence": override.confidence.value if override.confidence else None,
            }
            for key, override in sorted(config.rule_overrides.items())
        },
        "trusted_packages": list(config.trusted_packages),
        "max_files": config.max_files,
        "max_file_bytes": config.max_file_bytes,
        "max_total_file_bytes": config.max_total_file_bytes,
        "max_scanner_output_bytes": config.max_scanner_output_bytes,
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True).encode("utf-8")
    ).hexdigest()


def cache_key(
    task_name: str,
    task_version: str,
    digest: str,
    file_digests: Iterable[str],
) -> str:
    """Build the versioned content key for one task's cached result."""
    joined = "\0".join(sorted(file_digests))
    material = f"{CACHE_VERSION}\0{task_name}\0{task_version}\0{digest}\0{joined}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def user_cache_dir(env: Mapping[str, str] | None = None) -> Path:
    """Follow the OS user cache convention for VibeCheck."""
    environment = os.environ if env is None else env
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "vibecheck"
    if os.name == "nt":
        base = environment.get("LOCALAPPDATA") or str(
            Path.home() / "AppData" / "Local"
        )
        return Path(base) / "vibecheck" / "Cache"
    base = environment.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "vibecheck"


class CacheStore:
    """Small, corruption-tolerant JSON cache with atomic private writes."""

    def __init__(
        self,
        directory: Path,
        *,
        ttl_seconds: float = CACHE_TTL_SECONDS,
    ) -> None:
        self.directory = Path(directory)
        self.ttl_seconds = ttl_seconds

    def _ensure_directory(self) -> None:
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        with contextlib.suppress(OSError):
            os.chmod(self.directory, 0o700)

    def path_for(self, key: str) -> Path:
        return self.directory / f"{key}.json"

    def read(self, key: str) -> dict[str, object] | None:
        """Return a valid, unexpired, successful entry, or None."""
        path = self.path_for(key)
        try:
            raw = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return None
        try:
            data = json.loads(raw)
        except ValueError:
            return None
        if not isinstance(data, dict):
            return None
        if data.get("version") != CACHE_VERSION or data.get("key") != key:
            return None
        if data.get("status") != ScannerState.RAN.value:
            # A cached result may never upgrade a skipped/failed state.
            return None
        created_at = data.get("created_at")
        if isinstance(created_at, bool) or not isinstance(created_at, (int, float)):
            return None
        if time.time() - float(created_at) > self.ttl_seconds:
            return None
        findings = data.get("findings")
        if not isinstance(findings, list):
            return None
        return data

    def read_findings(self, key: str) -> tuple[Finding, ...] | None:
        data = self.read(key)
        if data is None:
            return None
        try:
            return tuple(
                finding_from_dict(item)
                for item in data.get("findings", [])  # type: ignore[union-attr]
                if isinstance(item, Mapping)
            )
        except (TypeError, ValueError):
            return None

    def write(
        self,
        key: str,
        *,
        task: str,
        status: ScannerState,
        findings: Iterable[Finding],
        duration_ms: int = 0,
    ) -> None:
        """Atomically store a successful result. Failures are ignored."""
        if status is not ScannerState.RAN:
            return
        serialized = [model_to_dict(finding) for finding in findings]
        payload = {
            "version": CACHE_VERSION,
            "key": key,
            "task": task,
            "status": status.value,
            "findings": serialized,
            "findings_count": len(serialized),
            "created_at": time.time(),
            "duration_ms": max(0, int(duration_ms)),
        }
        data = json.dumps(payload, sort_keys=True).encode("utf-8")
        try:
            self._ensure_directory()
            target = self.path_for(key)
            temp = self.directory / (
                f".{key}.{os.getpid()}.{threading.get_ident()}.tmp"
            )
            descriptor = os.open(
                temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
            )
            try:
                os.write(descriptor, data)
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            os.replace(temp, target)
            with contextlib.suppress(OSError):
                os.chmod(target, 0o600)
        except OSError:
            # Cache failures never break a scan.
            return


def store_for(config: VibeCheckConfig) -> CacheStore | None:
    """Return the configured cache store, or None when caching is disabled."""
    if not config.cache_enabled:
        return None
    directory = config.cache_dir if config.cache_dir is not None else user_cache_dir()
    return CacheStore(directory)


__all__ = [
    "CACHE_TTL_SECONDS",
    "CACHE_VERSION",
    "CacheStore",
    "cache_key",
    "config_digest",
    "store_for",
    "user_cache_dir",
]
