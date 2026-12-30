"""Lookup and canonicalization APIs for the rule catalog."""

from __future__ import annotations

import dataclasses
from collections.abc import Iterable

from vibecheck.models import (
    Finding,
    FindingCategory,
    RuleMetadata,
    default_canonical_rule_id,
)
from vibecheck.rule_catalog import RULES
from vibecheck.rule_ids import canonical_rule_id_for

_RULES_BY_ID: dict[str, RuleMetadata] = {rule.id: rule for rule in RULES}


def canonicalize_finding(finding: Finding) -> Finding:
    """Attach the canonical rule ID and keep identity fields consistent."""
    canonical = canonical_rule_id_for(finding.tool, finding.rule)
    if canonical is None:
        canonical = finding.canonical_rule_id or default_canonical_rule_id(
            finding.tool, finding.rule
        )
    if canonical == finding.canonical_rule_id:
        return finding
    return dataclasses.replace(
        finding,
        canonical_rule_id=canonical,
        fingerprint="",
        id="",
    )


def category_for_rule_id(rule_id: str) -> FindingCategory:
    """Best-effort category for a canonical rule ID."""
    metadata = _RULES_BY_ID.get(rule_id)
    if metadata is not None:
        return metadata.category
    parts = rule_id.split(".")
    if len(parts) >= 2:
        section = parts[1].replace("-", "_")
        for category in FindingCategory:
            if category.value == section:
                return category
    return FindingCategory.QUALITY


def get_rule(rule_id: str) -> RuleMetadata:
    """Return the curated metadata for *rule_id*.

    Raises ``KeyError`` when the ID is not part of the catalogue.
    """
    try:
        return _RULES_BY_ID[rule_id]
    except KeyError:
        raise KeyError(f"unknown rule: {rule_id}") from None


def is_known_rule(rule_id: str) -> bool:
    return rule_id in _RULES_BY_ID


def rule_ids() -> tuple[str, ...]:
    return tuple(sorted(_RULES_BY_ID))


def list_rules(
    *,
    category: FindingCategory | None = None,
    source: str | None = None,
) -> list[RuleMetadata]:
    """List curated rules in a deterministic order."""
    selected: Iterable[RuleMetadata] = RULES
    if category is not None:
        selected = [rule for rule in selected if rule.category is category]
    if source is not None:
        selected = [rule for rule in selected if rule.source == source]
    return sorted(selected, key=lambda rule: rule.id)
