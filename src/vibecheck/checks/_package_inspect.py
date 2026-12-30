"""Bounded package registry lookup and cache helpers."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping, MutableMapping

from vibecheck.checks._package_parse import (
    LookupResult,
    _payload_age_days,
    _registry_url,
)
from vibecheck.checks.typosquat_data import normalize_package_name

_ALLOWED_HOSTS = frozenset({"pypi.org", "registry.npmjs.org"})
_MAX_RESPONSE_BYTES = 262_144


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Allow redirects only between the two fixed registry hosts."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _ = (fp, code, msg, headers)
        target = urllib.parse.urlparse(newurl)
        if target.scheme != "https" or target.hostname not in _ALLOWED_HOSTS:
            return None
        return urllib.request.Request(newurl, headers=dict(req.header_items()))


class PackageLookup:
    """Query the two supported package registries with a hard timeout."""

    def __init__(self, *, timeout: float = 6.0, opener: object | None = None) -> None:
        self.timeout = min(max(float(timeout), 0.1), 6.0)
        self._opener = opener or urllib.request.build_opener(
            _SafeRedirectHandler()
        )

    def _open(self, request: urllib.request.Request):
        return self._opener.open(request, timeout=self.timeout)  # type: ignore[union-attr]

    def lookup(self, name: str, ecosystem: str) -> LookupResult:
        normalized_ecosystem = ecosystem.strip().lower()
        normalized_name = normalize_package_name(name, normalized_ecosystem)
        url = _registry_url(normalized_name, normalized_ecosystem)
        if url is None:
            return LookupResult(None, None, "unknown")
        request = urllib.request.Request(
            url,
            headers={"Accept": "application/json", "User-Agent": "vibecheck/2"},
        )
        try:
            with self._open(request) as response:
                if getattr(response, "status", 200) == 404:
                    return LookupResult(False, None, "missing")
                final_url = urllib.parse.urlparse(response.geturl())
                if final_url.scheme != "https" or final_url.hostname not in _ALLOWED_HOSTS:
                    return LookupResult(None, None, "unknown")
                raw = response.read(_MAX_RESPONSE_BYTES + 1)
                if len(raw) > _MAX_RESPONSE_BYTES:
                    return LookupResult(None, None, "unknown")
                payload = json.loads(raw.decode("utf-8", errors="replace"))
                if not isinstance(payload, Mapping):
                    return LookupResult(None, None, "unknown")
                return LookupResult(
                    True,
                    _payload_age_days(payload, normalized_ecosystem),
                    "found",
                )
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return LookupResult(False, None, "missing")
            return LookupResult(None, None, "unknown")
        except (urllib.error.URLError, OSError, TimeoutError, ValueError):
            return LookupResult(None, None, "unknown")


class _PredicateLookup:
    """Compatibility adapter for the old boolean lookup callable."""

    def __init__(self, predicate: object) -> None:
        self.predicate = predicate

    def lookup(self, name: str, ecosystem: str) -> LookupResult:
        try:
            value = self.predicate(name, ecosystem)  # type: ignore[operator]
        except Exception:  # noqa: BLE001 - lookup failures are explicitly unknown
            return LookupResult(None, None, "unknown")
        if isinstance(value, LookupResult):
            return value
        if value is True:
            return LookupResult(True, None, "found")
        if value is False:
            return LookupResult(False, None, "missing")
        return LookupResult(None, None, "unknown")


def _cache_get(cache: object, key: str) -> LookupResult | None:
    if cache is None:
        return None
    getter = getattr(cache, "get", None)
    if not callable(getter):
        return None
    try:
        value = getter(key)
    except Exception:  # noqa: BLE001 - corrupt cache entries are ignored
        return None
    return value if isinstance(value, LookupResult) else None


def _cache_set(cache: object, key: str, result: LookupResult) -> None:
    if cache is None or result.exists is None:
        return
    setter = getattr(cache, "set", None)
    if callable(setter):
        try:
            setter(key, result)
        except Exception:  # noqa: BLE001 - cache writes are best effort
            return
        return
    if isinstance(cache, MutableMapping):
        try:
            cache[key] = result
        except Exception:  # noqa: BLE001 - cache writes are best effort
            return


def cache_key(name: str, ecosystem: str) -> str:
    normalized = normalize_package_name(name, ecosystem)
    return f"package-intel-v1:{ecosystem}:{normalized}"


def lookup_package(
    name: str,
    ecosystem: str,
    *,
    timeout: float = 6.0,
    opener: object | None = None,
) -> LookupResult:
    """§7 compatibility entry point for one bounded registry lookup."""
    return PackageLookup(timeout=timeout, opener=opener).lookup(name, ecosystem)

