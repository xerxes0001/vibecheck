"""Checks for open Firebase rules and PostgreSQL tables without RLS."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path

from vibecheck.checks.base import CheckContext, fix_prompt_for, make_finding
from vibecheck.checks.manifest_parsers import record_file_warning
from vibecheck.graph.extractors.baas import (
    json_true_lines as _json_true_lines,
)
from vibecheck.graph.extractors.baas import (
    strip_rules_comments as _strip_rules_comments,
)
from vibecheck.graph.extractors.baas import (
    walk_true_rules as _walk_true_rules,
)
from vibecheck.graph.extractors.database import line_at as _line_at
from vibecheck.graph.extractors.database import (
    normalize_identifier as _normalize_identifier,
)
from vibecheck.graph.extractors.database import sql_statements as _sql_statements
from vibecheck.models import (
    Confidence,
    Finding,
    FindingCategory,
    Severity,
)
from vibecheck.redaction import redact_text
from vibecheck.rules import get_rule

_ALLOW_RULE = re.compile(
    r"\ballow\s+([^:;{}]+?)\s*:\s*if\s+([^;{}]+);",
    re.IGNORECASE | re.DOTALL,
)
_EXPIRY_CONDITION = re.compile(
    r"\brequest\.time\s*<=?\s*timestamp\.date\s*\(\s*"
    r"(?P<year>\d{4})\s*,\s*(?P<month>\d{1,2})\s*,\s*(?P<day>\d{1,2})\s*\)",
    re.IGNORECASE,
)
_IDENTIFIER = r'(?:"[^"]+"|[A-Za-z_][A-Za-z0-9_$]*)'
_CREATE_TABLE = re.compile(
    rf"\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?"
    rf"(?:(?P<schema>{_IDENTIFIER})\.)?(?P<table>{_IDENTIFIER})",
    re.IGNORECASE,
)
_ENABLE_RLS = re.compile(
    rf"\bALTER\s+TABLE\s+(?:ONLY\s+)?(?:IF\s+EXISTS\s+)?"
    rf"(?:(?P<schema>{_IDENTIFIER})\.)?(?P<table>{_IDENTIFIER})"
    rf"[\s\S]*?\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b",
    re.IGNORECASE,
)
_CREATE_POLICY = re.compile(
    rf"\bCREATE\s+POLICY\s+(?P<policy>{_IDENTIFIER})\s+ON\s+"
    rf"(?:(?P<schema>{_IDENTIFIER})\.)?(?P<table>{_IDENTIFIER})",
    re.IGNORECASE,
)
_POLICY_FOR = re.compile(
    r"\bFOR\s+(SELECT|INSERT|UPDATE|DELETE|ALL)\b",
    re.IGNORECASE,
)
_TRUE_CONDITION = re.compile(
    r"\b(?:USING|WITH\s+CHECK)\s*\(\s*(?:TRUE|\(\s*TRUE\s*\))\s*\)",
    re.IGNORECASE,
)


def _add_warning(context: CheckContext, message: str) -> None:
    record_file_warning(context.files, message)


def _condition_is_open(condition: str) -> bool:
    normalized = re.sub(r"\s+", " ", condition.strip().lower())
    return bool(
        normalized == "true"
        or re.search(r"(?:^|\|\|)\s*true\s*(?:$|\|\|)", normalized)
    )


def _condition_is_expired(condition: str) -> bool:
    match = _EXPIRY_CONDITION.search(condition)
    if match is None:
        return False
    try:
        expiry = datetime(
            int(match.group("year")),
            int(match.group("month")),
            int(match.group("day")),
            tzinfo=UTC,
        )
    except ValueError:
        return False
    return expiry.date() < datetime.now(UTC).date()


class BaasMisconfigCheck:
    """Detect open Firebase policies and public tables missing RLS."""

    name = "baas-misconfig"
    version = "2"
    rule_ids = (
        "vibecheck.baas.open-rules",
        "vibecheck.baas.missing-rls",
        "vibecheck.baas.permissive-write-policy",
    )

    def run(self, target: CheckContext | str | Path) -> list[Finding]:
        context = target
        if not isinstance(context, CheckContext):
            from vibecheck.checks import build_check_context

            context = build_check_context(Path(target))
        findings: list[Finding] = []
        for source in context.files.iter_text(()):
            name = source.path.name
            if name.endswith(".rules"):
                findings.extend(self._scan_rules(source.relative, source.text))
            elif name == "database.rules.json":
                findings.extend(
                    self._scan_database_rules(context, source.relative, source.text)
                )
            elif source.path.suffix.lower() == ".sql":
                findings.extend(self._scan_sql(source.relative, source.text))
        findings.sort(
            key=lambda finding: (
                finding.file or "",
                finding.line or 0,
                finding.canonical_rule_id,
            )
        )
        return findings

    def _scan_rules(self, relative: str, text: str) -> list[Finding]:
        cleaned = _strip_rules_comments(text)
        findings: list[Finding] = []
        for match in _ALLOW_RULE.finditer(cleaned):
            actions = re.sub(r"\s+", " ", match.group(1).strip())
            condition = match.group(2).strip()
            if not (_condition_is_open(condition) or _condition_is_expired(condition)):
                continue
            line = _line_at(cleaned, match.start())
            reason = (
                "an expired time condition"
                if _condition_is_expired(condition)
                else "an unconditional true check"
            )
            findings.append(
                make_finding(
                    check=self.name,
                    rule="open-rules",
                    canonical_rule_id="vibecheck.baas.open-rules",
                    title="Database or storage rules allow public access",
                    severity=Severity.FIX_NOW,
                    confidence=Confidence.HIGH,
                    category=FindingCategory.BAAS,
                    file=relative,
                    line=line,
                    snippet=match.group(0).splitlines()[0],
                    symbol=f"{relative}:{actions}:{line}",
                    explanation=(
                        f"This rule allows {actions} using {reason}, so no signed-in user or "
                        "ownership check protects the data."
                    ),
                    impact=(
                        "Anyone on the internet can read or change every matching record "
                        "with the project's public client key."
                    ),
                    fix_prompt=fix_prompt_for(
                        f"{relative}:{line}",
                        "require request.auth and compare the user ID with the record owner "
                        "instead of allowing true.",
                    ),
                )
            )
        return findings

    def _scan_database_rules(
        self, context: CheckContext, relative: str, text: str
    ) -> list[Finding]:
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            _add_warning(context, f"could not parse {relative}")
            return []
        open_rules = _walk_true_rules(data)
        line_buckets = _json_true_lines(text)
        findings: list[Finding] = []
        for path, key in open_rules:
            matches = line_buckets.get(key, [])
            line = matches.pop(0) if matches else 1
            location_path = "/".join(path)
            findings.append(
                make_finding(
                    check=self.name,
                    rule="open-rules",
                    canonical_rule_id="vibecheck.baas.open-rules",
                    title="Realtime database rule allows public access",
                    severity=Severity.FIX_NOW,
                    confidence=Confidence.HIGH,
                    category=FindingCategory.BAAS,
                    file=relative,
                    line=line,
                    snippet=redact_text(f'"{key}": true'),
                    symbol=location_path,
                    explanation=(
                        f"The rule at {location_path} is set to true, so every client can "
                        "read or write this database path without signing in."
                    ),
                    impact=(
                        "A public client can download, replace, or erase all data under this "
                        "path."
                    ),
                    fix_prompt=fix_prompt_for(
                        f"{relative}:{line}",
                        f"replace {key}: true with a rule that checks auth and validates "
                        "the affected user ID.",
                    ),
                )
            )
        return findings

    def _scan_sql(self, relative: str, text: str) -> list[Finding]:
        statements = _sql_statements(text)
        enabled_tables: set[tuple[str, str]] = set()
        for _line, statement in statements:
            enable = _ENABLE_RLS.match(statement)
            if enable is not None:
                schema = enable.group("schema")
                schema_name = (
                    _normalize_identifier(schema) if schema is not None else "public"
                )
                enabled_tables.add(
                    (schema_name, _normalize_identifier(enable.group("table")))
                )

        findings: list[Finding] = []
        for line, statement in statements:
            create = _CREATE_TABLE.match(statement)
            if create is not None:
                schema = create.group("schema")
                if schema is None or _normalize_identifier(schema) == "public":
                    table = _normalize_identifier(create.group("table"))
                    if ("public", table) not in enabled_tables:
                        findings.append(self._missing_rls(relative, line, table))

            policy = _CREATE_POLICY.match(statement)
            if policy is None:
                continue
            schema = policy.group("schema")
            if schema is not None and _normalize_identifier(schema) != "public":
                continue
            table = _normalize_identifier(policy.group("table"))
            action_match = _POLICY_FOR.search(statement)
            action = (
                action_match.group(1).upper() if action_match is not None else "ALL"
            )
            if action == "SELECT" or not _TRUE_CONDITION.search(statement):
                continue
            policy_name = _normalize_identifier(policy.group("policy"))
            findings.append(
                self._permissive_policy(relative, line, table, policy_name, action)
            )
        return findings

    def _missing_rls(self, relative: str, line: int, table: str) -> Finding:
        return make_finding(
            check=self.name,
            rule="missing-rls",
            canonical_rule_id="vibecheck.baas.missing-rls",
            title=f"Table {table} is created without row-level security",
            severity=Severity.FIX_NOW,
            confidence=Confidence.MEDIUM,
            category=FindingCategory.BAAS,
            file=relative,
            line=line,
            snippet=f"create table public.{table}",
            symbol=f"public.{table}",
            explanation=(
                f"The public.{table} table is created, but this migration never enables "
                "row-level security for it."
            ),
            impact=(
                "Any client using the public Supabase key can query or change rows unless "
                "the database has a separate access control layer."
            ),
            fix_prompt=fix_prompt_for(
                f"{relative}:{line}",
                f"add ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY and policies that "
                "match each row to the signed-in user.",
            ),
        )

    def _permissive_policy(
        self,
        relative: str,
        line: int,
        table: str,
        policy_name: str,
        action: str,
    ) -> Finding:
        return make_finding(
            check=self.name,
            rule="permissive-write-policy",
            canonical_rule_id="vibecheck.baas.permissive-write-policy",
            title=f"Write policy {policy_name} allows every row",
            severity=Severity.FIX_NOW,
            confidence=Confidence.HIGH,
            category=FindingCategory.BAAS,
            file=relative,
            line=line,
            snippet=f"create policy {policy_name} on public.{table} for {action.lower()} using (true)",
            symbol=f"public.{table}:{policy_name}",
            explanation=(
                f"The {action} policy on public.{table} uses a condition that is always "
                "true, so it does not restrict which rows the client can change."
            ),
            impact=(
                "Every client allowed to call the API can modify rows belonging to other "
                "users."
            ),
            fix_prompt=fix_prompt_for(
                f"{relative}:{line}",
                f"change the {policy_name} policy condition from true to a check such as "
                "auth.uid() = user_id.",
            ),
        )


baas_misconfig_check = BaasMisconfigCheck()
CHECKS = (baas_misconfig_check,)
RULE_METADATA = (
    get_rule("vibecheck.baas.open-rules"),
    get_rule("vibecheck.baas.missing-rls"),
    get_rule("vibecheck.baas.permissive-write-policy"),
)

__all__ = [
    "CHECKS",
    "RULE_METADATA",
    "BaasMisconfigCheck",
    "baas_misconfig_check",
]
