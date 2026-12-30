"""Load v1 and v2 findings baselines without trusting their contents.

The verifier accepts either a legacy v1 JSON array of finding objects or any
v2 report that contains a ``findings`` array.  Baseline files are user input:
they are size-capped, parsed as pure JSON, and every object is coerced through
the canonical v2 model so malformed input fails with a configuration error
instead of a traceback.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final

from vibecheck.config import ConfigError
from vibecheck.models import (
    Finding,
    coerce_legacy_finding,
    finding_from_dict,
    verify_report_from_dict,
)
from vibecheck.rules import canonicalize_finding

MAX_BASELINE_BYTES: Final[int] = 32 * 1024 * 1024


def load_baseline(path: Path | str) -> tuple[Finding, ...]:
    """Return the canonical findings stored in *path*.

    Raises :class:`ConfigError` when the file is missing, oversized, not valid
    UTF-8/JSON, or does not contain a supported findings collection.
    """
    baseline_path = Path(path)
    try:
        if not baseline_path.is_file():
            raise ConfigError("baseline file does not exist")
        with baseline_path.open("rb") as handle:
            raw = handle.read(MAX_BASELINE_BYTES + 1)
    except OSError as error:
        raise ConfigError("baseline file could not be read") from error
    if len(raw) > MAX_BASELINE_BYTES:
        raise ConfigError("baseline file is too large")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ConfigError("baseline file is not valid UTF-8") from error
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as error:
        raise ConfigError("baseline file is not valid JSON") from error

    if isinstance(payload, list):
        return _coerce_items(payload)
    if isinstance(payload, Mapping):
        raw_findings = payload.get("findings")
        if raw_findings is None:
            if "tool" in payload and "rule" in payload:
                return (_coerce_mapping(payload),)
            raise ConfigError("baseline JSON does not contain a findings array")
        if not isinstance(raw_findings, list):
            raise ConfigError("baseline findings must be an array")
        if raw_findings and all(
            isinstance(item, Mapping) and isinstance(item.get("finding"), Mapping)
            for item in raw_findings
        ):
            try:
                report = verify_report_from_dict(payload)
            except (TypeError, ValueError) as error:
                raise ConfigError("baseline verification report is malformed") from error
            return tuple(canonicalize_finding(item.finding) for item in report.findings)
        return _coerce_items(raw_findings)
    raise ConfigError("baseline JSON must be an array or report object")


def _coerce_items(items: Sequence[object]) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    for item in items:
        if not isinstance(item, Mapping):
            raise ConfigError("each baseline finding must be an object")
        nested = item.get("finding")
        if isinstance(nested, Mapping):
            findings.append(_coerce_mapping(nested))
        else:
            findings.append(_coerce_mapping(item))
    return tuple(findings)


def _coerce_mapping(item: Mapping[str, object]) -> Finding:
    if not any(key in item for key in ("rule", "tool", "canonical_rule_id")):
        raise ConfigError("baseline finding is malformed")
    try:
        if "canonical_rule_id" in item or "fingerprint" in item:
            finding = finding_from_dict(item)
        else:
            finding = coerce_legacy_finding(item)
    except (TypeError, ValueError) as error:
        raise ConfigError("baseline finding is malformed") from error
    return canonicalize_finding(finding)


__all__ = ["MAX_BASELINE_BYTES", "load_baseline"]
