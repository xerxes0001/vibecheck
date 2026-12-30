"""Canonical rule identities, metadata, and source-priority ordering."""

from __future__ import annotations

from vibecheck.models import safe_rule_fragment
from vibecheck.rule_catalog import LENS_RULES, RULES
from vibecheck.rule_ids import canonical_rule_id_for
from vibecheck.rule_legacy import (
    CONFIDENCE_RANK,
    SOURCE_PRIORITY,
    UNKNOWN_SOURCE_PRIORITY,
    source_priority,
)
from vibecheck.rule_lookup import (
    canonicalize_finding,
    category_for_rule_id,
    get_rule,
    is_known_rule,
    list_rules,
    rule_ids,
)

__all__ = [
    "CONFIDENCE_RANK",
    "LENS_RULES",
    "RULES",
    "SOURCE_PRIORITY",
    "UNKNOWN_SOURCE_PRIORITY",
    "canonical_rule_id_for",
    "canonicalize_finding",
    "category_for_rule_id",
    "get_rule",
    "is_known_rule",
    "list_rules",
    "rule_ids",
    "safe_rule_fragment",
    "source_priority",
]
