"""Package registry response parsing helpers."""

from __future__ import annotations

import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime

_MAX_PACKAGE_NAME_CHARS = 214


@dataclass(frozen=True, slots=True)
class LookupResult:
    """What one package lookup actually established."""

    exists: bool | None
    age_days: int | None = None
    status: str = "unknown"


def _parse_timestamp(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    raw = value.strip()
    if raw.endswith("Z"):
        raw = f"{raw[:-1]}+00:00"
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _age_days(value: object) -> int | None:
    parsed = _parse_timestamp(value)
    if parsed is None:
        return None
    delta = datetime.now(UTC) - parsed
    return max(0, delta.days)


def _payload_age_days(payload: Mapping[str, object], ecosystem: str) -> int | None:
    if ecosystem == "pypi":
        releases = payload.get("releases")
        timestamps: list[datetime] = []
        if isinstance(releases, Mapping):
            for files in releases.values():
                if not isinstance(files, list):
                    continue
                for item in files:
                    if not isinstance(item, Mapping):
                        continue
                    parsed = _parse_timestamp(item.get("upload_time_iso_8601"))
                    if parsed is not None:
                        timestamps.append(parsed)
        if timestamps:
            return max(0, (datetime.now(UTC) - min(timestamps)).days)
    else:
        time_data = payload.get("time")
        if isinstance(time_data, Mapping):
            created = _parse_timestamp(time_data.get("created"))
            if created is not None:
                return max(0, (datetime.now(UTC) - created).days)
    return None


def _registry_url(name: str, ecosystem: str) -> str | None:
    if not name or len(name) > _MAX_PACKAGE_NAME_CHARS:
        return None
    if ecosystem == "pypi":
        quoted = urllib.parse.quote(name, safe="-_.~")
        return f"https://pypi.org/pypi/{quoted}/json"
    quoted = urllib.parse.quote(name, safe="@/-_.~")
    return f"https://registry.npmjs.org/{quoted}"

