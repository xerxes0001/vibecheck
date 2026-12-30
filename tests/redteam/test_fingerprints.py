"""Deterministic property tests for fingerprints and canonical merging."""

from __future__ import annotations

import random

from vibecheck.merge import merge_findings
from vibecheck.models import (
    Confidence,
    Finding,
    FindingCategory,
    Severity,
    fingerprint_for,
)

SEED = 20261226
PROPERTY_CASES = 1_000


def _finding(*, line: int, snippet: str, rule: str = "rule-a") -> Finding:
    return Finding(
        tool="property-test",
        rule=rule,
        canonical_rule_id=f"vibecheck.property.{rule}",
        title="Property finding",
        severity=Severity.FIX_SOON,
        confidence=Confidence.MEDIUM,
        category=FindingCategory.QUALITY,
        file="src/payments.py",
        line=line,
        snippet=snippet,
    )


def test_fingerprints_survive_one_thousand_line_and_indent_shifts():
    generator = random.Random(SEED)
    base = "result = charge(account_id, amount)"
    expected = fingerprint_for(_finding(line=1, snippet=base))
    observed = {expected}

    for _ in range(PROPERTY_CASES):
        before = " " * generator.randint(0, 32)
        between = " " * generator.randint(1, 12)
        after = "\t" * generator.randint(0, 8)
        anchor = (
            before
            + "result"
            + between
            + "="
            + between
            + "charge(account_id,"
            + between
            + "amount)"
            + after
        )
        finding = _finding(line=generator.randint(1, 100_000), snippet=anchor)
        observed.add(fingerprint_for(finding))

    assert observed == {expected}


def test_one_thousand_distinct_code_anchors_produce_distinct_fingerprints():
    generator = random.Random(SEED)
    fingerprints: set[str] = set()
    for index in range(PROPERTY_CASES):
        suffix = generator.getrandbits(64)
        anchor = f"return calculate_{index}(order_{index}, nonce_{suffix})"
        finding = _finding(line=index + 1, snippet=anchor)
        fingerprints.add(fingerprint_for(finding))

    assert len(fingerprints) == PROPERTY_CASES


def test_merge_is_order_independent_and_lossless_for_unique_rules():
    generator = random.Random(SEED)
    items = [
        _finding(
            line=index + 1,
            snippet=f"value_{index} = transform_{index}()",
            rule=f"unique-rule-{index}",
        )
        for index in range(PROPERTY_CASES)
    ]
    expected = merge_findings(items)
    shuffled = list(items)
    generator.shuffle(shuffled)

    assert merge_findings(shuffled) == expected
    assert merge_findings(reversed(items)) == expected
    assert len(expected) == PROPERTY_CASES
    assert {item.fingerprint for item in expected} == {
        item.fingerprint for item in items
    }