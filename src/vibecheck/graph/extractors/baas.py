"""Shared Firebase/Supabase BaaS policy extraction helpers."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from vibecheck.filesystem import FileIndex
from vibecheck.models import Confidence

_ALLOW_RULE = re.compile(
    r"\ballow\s+([^:;{}]+?)\s*:\s*if\s+([^;{}]+);",
    re.IGNORECASE | re.DOTALL,
)
_OPEN_BOOLEAN_KEY = re.compile(
    r"""["'](\.(?:read|write))["']\s*:\s*true\b""",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True, kw_only=True)
class BaasPolicy:
    file: str
    line: int
    path: str
    rule: str
    open: bool
    confidence: Confidence = Confidence.HIGH


def strip_rules_comments(text: str) -> str:
    """Remove Firebase rule comments while preserving line layout."""
    output: list[str] = []
    index = 0
    quote = ""
    while index < len(text):
        char = text[index]
        next_char = text[index + 1] if index + 1 < len(text) else ""
        if quote:
            output.append(char)
            if char == "\\" and next_char:
                output.append(next_char)
                index += 2
                continue
            if char == quote:
                quote = ""
            index += 1
            continue
        if char in {'"', "'"}:
            quote = char
            output.append(char)
            index += 1
            continue
        if char == "/" and next_char == "/":
            index += 2
            while index < len(text) and text[index] not in "\r\n":
                index += 1
            continue
        if char == "/" and next_char == "*":
            index += 2
            while index + 1 < len(text) and text[index : index + 2] != "*/":
                output.append("\n" if text[index] == "\n" else " ")
                index += 1
            index = min(len(text), index + 2)
            continue
        output.append(char)
        index += 1
    return "".join(output)


def json_true_lines(text: str) -> dict[str, list[int]]:
    """Map Firebase realtime-database keys to lines where they are ``true``."""
    lines: dict[str, list[int]] = {}
    for number, line in enumerate(text.splitlines(), start=1):
        for match in _OPEN_BOOLEAN_KEY.finditer(line):
            lines.setdefault(match.group(1).lower(), []).append(number)
    return lines


def walk_true_rules(
    value: object,
    path: tuple[str, ...] = (),
    *,
    depth: int = 0,
) -> list[tuple[tuple[str, ...], str]]:
    """Walk JSON rules and return every true read/write leaf."""
    if depth > 32:
        return []
    found: list[tuple[tuple[str, ...], str]] = []
    if isinstance(value, dict):
        for raw_key, child in value.items():
            key = str(raw_key)
            lowered = key.lower()
            if lowered in {".read", ".write"} and child is True:
                found.append(((*path, key), lowered))
            elif key not in {".read", ".write"}:
                found.extend(walk_true_rules(child, (*path, key), depth=depth + 1))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            found.extend(walk_true_rules(child, (*path, str(index)), depth=depth + 1))
    return found


def _condition_is_open(condition: str) -> bool:
    normalized = re.sub(r"\s+", " ", condition.strip().lower())
    return bool(
        normalized == "true"
        or re.search(r"(?:^|\|\|)\s*true\s*(?:$|\|\|)", normalized)
    )


def _rules_policies(source: object) -> list[BaasPolicy]:
    text = source.text  # type: ignore[attr-defined]
    file = source.relative  # type: ignore[attr-defined]
    cleaned = strip_rules_comments(text)
    policies: list[BaasPolicy] = []
    for match in _ALLOW_RULE.finditer(cleaned):
        rule = re.sub(r"\s+", " ", match.group(1).strip())
        condition = match.group(2).strip()
        line = cleaned.count("\n", 0, match.start()) + 1
        policies.append(
            BaasPolicy(
                file=file,
                line=line,
                path=file,
                rule=rule,
                open=_condition_is_open(condition),
            )
        )
    return policies


def extract_baas_policies(files: FileIndex) -> tuple[BaasPolicy, ...]:
    """Extract Firebase and realtime-database allow policy records."""
    policies: list[BaasPolicy] = []
    for source in files.all_files:
        if source.path.name.endswith(".rules"):
            policies.extend(_rules_policies(source))
        elif source.path.name == "database.rules.json":
            try:
                data = json.loads(source.text)
            except json.JSONDecodeError:
                continue
            for path, key in walk_true_rules(data):
                policies.append(
                    BaasPolicy(
                        file=source.relative,
                        line=1,
                        path="/".join(path),
                        rule=key,
                        open=True,
                    )
                )
    return tuple(
        sorted(
            policies,
            key=lambda policy: (
                policy.file,
                policy.line,
                policy.path,
                policy.rule,
                policy.open,
            ),
        )
    )


__all__ = [
    "BaasPolicy",
    "extract_baas_policies",
    "json_true_lines",
    "strip_rules_comments",
    "walk_true_rules",
]
