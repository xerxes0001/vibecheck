"""Unit tests for merge, explanation, deduplication, and check association."""

from __future__ import annotations

from dataclasses import replace

from vibecheck.explain import RuleText, TemplateLibrary, render_fix_prompt
from vibecheck.ids import finding_id
from vibecheck.merge import MergeResult, merge_outcomes
from vibecheck.models import CheckKind, CheckStatus, Confidence, Severity
from vibecheck.runners.base import RawFinding, RunnerOutcome


def rule_text(
    *,
    title: str = "Example problem",
    severity: Severity = Severity.FIX_SOON,
    confidence: Confidence = Confidence.HIGH,
    problem: str = "something is wrong",
    plain_explanation: str = "This line has a problem you should fix.",
    what_could_happen: str = "The app could misbehave.",
    category: str = "general",
) -> RuleText:
    return RuleText(
        title=title,
        severity=severity,
        confidence=confidence,
        problem=problem,
        plain_explanation=plain_explanation,
        what_could_happen=what_could_happen,
        category=category,
    )


def make_library(entries: dict[str, RuleText]) -> TemplateLibrary:
    if not entries:
        entries = {"ruff/F821": rule_text()}
    return TemplateLibrary(entries)


def raw(
    *,
    tool: str = "ruff",
    rule: str = "ruff/A",
    file: str = "app.py",
    line: int = 10,
    end_line: int | None = None,
    snippet: str = "",
    category: str = "",
    metadata: dict[str, str] | None = None,
) -> RawFinding:
    return RawFinding(
        tool=tool,
        rule=rule,
        file=file,
        line=line,
        end_line=end_line,
        snippet=snippet,
        category=category,
        metadata=metadata or {},
    )


def outcome(
    *,
    tool: str = "ruff",
    status: CheckStatus = CheckStatus.RAN,
    reason_code: str = "",
    reason: str = "",
    raw_findings: list[RawFinding] | None = None,
    version: str | None = None,
    note: str = "",
    kind: CheckKind = CheckKind.SCANNER,
) -> RunnerOutcome:
    return RunnerOutcome(
        tool=tool,
        status=status,
        reason_code=reason_code,
        reason=reason,
        raw_findings=raw_findings or [],
        version=version,
        note=note,
        kind=kind,
    )


def test_convert_raw_finding_fills_all_finding_fields() -> None:
    library = make_library(
        {
            "ruff/F821": rule_text(
                title="Name is used before it is defined",
                severity=Severity.FIX_NOW,
                confidence=Confidence.HIGH,
                problem="a name is used before it is defined",
                plain_explanation="The code uses a name that was never created.",
                what_could_happen="The app crashes when this line runs.",
                category="undefined-name",
            )
        }
    )
    result = merge_outcomes(
        [
            outcome(
                tool="ruff",
                version="0.17.8",
                raw_findings=[
                    raw(
                        rule="ruff/F821",
                        file="src/app.py",
                        line=12,
                        snippet="print(missing_name)",
                    )
                ],
            )
        ],
        library=library,
    )

    assert isinstance(result, MergeResult)
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.id == finding_id(
        "ruff/F821", "src/app.py", 12, "Name is used before it is defined", "undefined-name"
    )
    assert finding.tool == "ruff"
    assert finding.rule == "ruff/F821"
    assert finding.title == "Name is used before it is defined"
    assert finding.severity is Severity.FIX_NOW
    assert finding.confidence is Confidence.HIGH
    assert finding.file == "src/app.py"
    assert finding.line == 12
    assert finding.snippet == "print(missing_name)"
    assert finding.plain_explanation == "The code uses a name that was never created."
    assert finding.what_could_happen == "The app crashes when this line runs."
    assert finding.fix_prompt == render_fix_prompt(
        "src/app.py", 12, "a name is used before it is defined"
    )
    assert finding.sources == ["ruff/F821"]
    assert finding.category == "undefined-name"
    assert finding.explanation_source == "template"
    assert result.warnings == []

    check = result.checks[0]
    assert check.status is CheckStatus.RAN
    assert check.version == "0.17.8"
    assert check.kind is CheckKind.SCANNER
    assert check.findings == [finding]


def test_bandit_tool_confidence_lowers_to_possible_unless_high() -> None:
    library = make_library(
        {
            "bandit/B105": rule_text(
                severity=Severity.FIX_NOW,
                confidence=Confidence.HIGH,
                category="secret",
            ),
            "ruff/F821": rule_text(severity=Severity.FIX_NOW, confidence=Confidence.HIGH),
        }
    )
    outcomes = [
        outcome(
            tool="bandit",
            raw_findings=[
                raw(
                    tool="bandit", rule="bandit/B105", line=1, metadata={"tool_confidence": "HIGH"}
                ),
                raw(
                    tool="bandit",
                    rule="bandit/B105",
                    line=5,
                    metadata={"tool_confidence": "MEDIUM"},
                ),
                raw(tool="bandit", rule="bandit/B105", line=10),
            ],
        ),
        outcome(
            tool="ruff",
            raw_findings=[
                raw(rule="ruff/F821", line=20, metadata={"tool_confidence": "LOW"}),
            ],
        ),
    ]

    result = merge_outcomes(outcomes, library=library)
    by_line = {finding.line: finding for finding in result.findings}
    assert by_line[1].confidence is Confidence.HIGH
    assert by_line[5].confidence is Confidence.POSSIBLE
    assert by_line[10].confidence is Confidence.POSSIBLE
    # Non-Bandit findings ignore the metadata hint.
    assert by_line[20].confidence is Confidence.HIGH


def test_dedupe_requires_same_file_category_and_overlapping_range() -> None:
    library = make_library(
        {
            "ruff/A": rule_text(
                severity=Severity.FIX_NOW, confidence=Confidence.HIGH, category="sql-injection"
            ),
            "ruff/B": rule_text(
                severity=Severity.FIX_SOON, confidence=Confidence.HIGH, category="sql-injection"
            ),
            "ruff/C": rule_text(
                severity=Severity.FIX_NOW, confidence=Confidence.HIGH, category="other-category"
            ),
            "ruff/D": rule_text(
                severity=Severity.FIX_NOW, confidence=Confidence.HIGH, category="sql-injection"
            ),
        }
    )
    # Overlap boundary is inclusive (end_line 10 overlaps line 10).
    outcomes = [
        outcome(
            tool="ruff",
            raw_findings=[
                raw(rule="ruff/A", file="app.py", line=8, end_line=10),
                raw(rule="ruff/B", file="app.py", line=10, end_line=12),
            ],
        )
    ]
    merged = merge_outcomes(outcomes, library=library)
    assert len(merged.findings) == 1
    assert merged.findings[0].sources == ["ruff/A", "ruff/B"]
    assert merged.findings[0].severity is Severity.FIX_NOW
    assert merged.findings[0].confidence is Confidence.HIGH
    assert merged.findings[0].line == 8

    # Non-overlapping ranges, different categories, and different files stay separate.
    separate = merge_outcomes(
        [
            outcome(
                tool="ruff",
                raw_findings=[
                    raw(rule="ruff/A", file="app.py", line=1, end_line=2),
                    raw(rule="ruff/D", file="app.py", line=4, end_line=5),
                    raw(rule="ruff/C", file="app.py", line=1, end_line=2),
                    raw(rule="ruff/A", file="other.py", line=1, end_line=2),
                ],
            )
        ],
        library=library,
    )
    assert len(separate.findings) == 4
    assert {finding.id for finding in separate.findings} == {
        finding_id(f.rule, f.file, f.line, f.title, f.category or "") for f in separate.findings
    }


def test_dedupe_merges_transitive_overlapping_cluster() -> None:
    library = make_library(
        {"ruff/A": rule_text(severity=Severity.FIX_SOON, category="swallowed-error")}
    )
    result = merge_outcomes(
        [
            outcome(
                tool="ruff",
                raw_findings=[
                    raw(rule="ruff/A", line=1, end_line=3),
                    raw(rule="ruff/A", line=3, end_line=5),
                    raw(rule="ruff/A", line=5, end_line=7),
                ],
            )
        ],
        library=library,
    )
    assert len(result.findings) == 1
    assert result.findings[0].line == 1
    assert result.findings[0].sources == ["ruff/A"]


def test_secret_category_is_always_secret() -> None:
    library = make_library(
        {
            "bandit/B105": rule_text(
                severity=Severity.FIX_NOW,
                confidence=Confidence.HIGH,
                category="hardcoded-secret",
            ),
            "gitleaks/aws": rule_text(
                severity=Severity.FIX_NOW,
                confidence=Confidence.HIGH,
                category="secret-assignment",
            ),
        }
    )
    result = merge_outcomes(
        [
            outcome(
                tool="bandit",
                raw_findings=[raw(tool="bandit", rule="bandit/B105", line=3, end_line=4)],
            ),
            outcome(
                tool="gitleaks",
                raw_findings=[raw(tool="gitleaks", rule="gitleaks/aws", line=4, end_line=5)],
            ),
        ],
        library=library,
    )
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.category == "secret"
    assert finding.sources == ["gitleaks/aws", "bandit/B105"]
    # gitleaks has higher tool priority than bandit and same severity/confidence.
    assert finding.rule == "gitleaks/aws"


def test_primary_selection_priority_and_merged_values() -> None:
    library = make_library(
        {
            "ruff/A": rule_text(
                title="Ruff primary",
                severity=Severity.FIX_NOW,
                confidence=Confidence.POSSIBLE,
                problem="ruff problem",
                plain_explanation="ruff explanation",
                what_could_happen="ruff risk",
                category="shared",
            ),
            "bandit/B110": rule_text(
                title="Bandit other",
                severity=Severity.FIX_SOON,
                confidence=Confidence.HIGH,
                problem="bandit problem",
                plain_explanation="bandit explanation",
                what_could_happen="bandit risk",
                category="shared",
            ),
            "ruff/C": rule_text(
                title="Ruff high",
                severity=Severity.FIX_NOW,
                confidence=Confidence.HIGH,
                category="shared",
            ),
        }
    )
    result = merge_outcomes(
        [
            outcome(
                tool="bandit",
                raw_findings=[
                    raw(
                        tool="bandit",
                        rule="bandit/B110",
                        line=7,
                        end_line=9,
                        snippet="bandit line",
                        metadata={"tool_confidence": "HIGH"},
                    )
                ],
            ),
            outcome(
                tool="ruff",
                raw_findings=[
                    raw(
                        tool="ruff",
                        rule="ruff/A",
                        line=8,
                        end_line=10,
                        snippet="ruff line",
                    ),
                    raw(
                        tool="ruff",
                        rule="ruff/C",
                        line=20,
                    ),
                ],
            ),
        ],
        library=library,
    )
    merged = next(f for f in result.findings if f.category == "shared" and f.line == 8)
    assert merged.rule == "ruff/A"
    assert merged.tool == "ruff"
    assert merged.title == "Ruff primary"
    assert merged.plain_explanation == "ruff explanation"
    assert merged.what_could_happen == "ruff risk"
    assert merged.fix_prompt == render_fix_prompt("app.py", 8, "ruff problem")
    assert merged.line == 8
    assert merged.snippet == "ruff line"
    assert merged.severity is Severity.FIX_NOW
    assert merged.confidence is Confidence.HIGH
    assert merged.sources == ["ruff/A", "bandit/B110"]

    # Same severity/confidence: tool priority breaks the tie (ruff before bandit).
    by_priority = merge_outcomes(
        [
            outcome(
                tool="bandit",
                raw_findings=[raw(tool="bandit", rule="bandit/B110", line=1, category="shared")],
            ),
            outcome(
                tool="ruff",
                raw_findings=[raw(tool="ruff", rule="ruff/A", line=1, category="shared")],
            ),
        ],
        library=library,
    )
    # ruff/A is Fix now; bandit/B110 is Fix soon, so ruff/A wins by severity.
    assert len(by_priority.findings) == 1
    assert by_priority.findings[0].rule == "ruff/A"
    assert by_priority.findings[0].sources == ["ruff/A", "bandit/B110"]


def test_tool_priority_order_when_severity_and_confidence_match() -> None:
    tools = [
        ("npm-audit", "npm-audit/x"),
        ("pip-audit", "pip-audit/x"),
        ("eslint", "eslint/x"),
        ("ruff", "ruff/x"),
        ("bandit", "bandit/x"),
        ("semgrep", "semgrep/x"),
        ("gitleaks", "gitleaks/x"),
        ("vibecheck", "own/x"),
    ]
    entries = {
        rule: rule_text(severity=Severity.FIX_SOON, confidence=Confidence.HIGH, category="same")
        for _, rule in tools
    }
    raw_findings = [raw(tool=tool, rule=rule, line=1, end_line=2) for tool, rule in tools]
    result = merge_outcomes(
        [outcome(tool="vibecheck", raw_findings=raw_findings)],
        library=make_library(entries),
    )
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.rule == "own/x"
    assert finding.sources[0] == "own/x"
    assert set(finding.sources) == {rule for _, rule in tools}


def test_final_findings_sorted_in_rank_order_and_ids_deterministic() -> None:
    library = make_library(
        {
            "ruff/A": rule_text(
                severity=Severity.MINOR, confidence=Confidence.HIGH, title="A", category="a"
            ),
            "ruff/B": rule_text(
                severity=Severity.FIX_NOW, confidence=Confidence.POSSIBLE, title="B", category="b"
            ),
            "ruff/C": rule_text(
                severity=Severity.FIX_NOW, confidence=Confidence.HIGH, title="C", category="c"
            ),
            "ruff/D": rule_text(
                severity=Severity.FIX_SOON, confidence=Confidence.HIGH, title="D", category="d"
            ),
        }
    )
    raw_findings = [
        raw(rule="ruff/A", file="b.py", line=1),
        raw(rule="ruff/D", file="a.py", line=2),
        raw(rule="ruff/B", file="a.py", line=2),
        raw(rule="ruff/C", file="b.py", line=1),
        raw(rule="ruff/C", file="a.py", line=5),
    ]
    first = merge_outcomes([outcome(raw_findings=raw_findings)], library=library)
    second = merge_outcomes([outcome(raw_findings=list(reversed(raw_findings)))], library=library)
    expected = [
        ("ruff/C", "a.py", 5),
        ("ruff/C", "b.py", 1),
        ("ruff/B", "a.py", 2),
        ("ruff/D", "a.py", 2),
        ("ruff/A", "b.py", 1),
    ]
    assert [(f.rule, f.file, f.line) for f in first.findings] == expected
    assert [f.id for f in first.findings] == [f.id for f in second.findings]
    for finding in first.findings:
        assert finding.id == finding_id(
            finding.rule, finding.file, finding.line, finding.title, finding.category or ""
        )


def test_unknown_rule_warns_without_raw_metadata_and_uses_fallback() -> None:
    library = make_library({"ruff/F821": rule_text()})
    result = merge_outcomes(
        [
            outcome(
                raw_findings=[
                    raw(
                        rule="ruff/UNKNOWN999",
                        line=4,
                        metadata={"password": "super-secret-value-123"},
                    )
                ]
            )
        ],
        library=library,
    )
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.severity is Severity.FIX_SOON
    assert finding.confidence is Confidence.POSSIBLE
    assert finding.category == "unknown:ruff/UNKNOWN999"
    assert finding.title == "Unrecognized rule: ruff/UNKNOWN999"
    assert len(result.warnings) == 1
    warning = result.warnings[0]
    assert "ruff/UNKNOWN999" in warning
    assert "super-secret-value-123" not in warning
    assert "password" not in warning


def test_snippet_text_and_path_are_masked_and_sanitized() -> None:
    secret_path = "sk-ant-1234567890abcdefghijklmnop.py"
    library = make_library(
        {
            "bandit/B105": rule_text(
                title="Hardcoded \x1b[31msecret\x1b[0m\nin title",
                problem="a password is hardcoded\nin the source",
                plain_explanation="Line one\x00\nline two uses vibecheck-demo-password-123",
                what_could_happen="Someone could read it \u2028 and misuse it.",
                category="secret",
            )
        }
    )
    result = merge_outcomes(
        [
            outcome(
                tool="bandit",
                raw_findings=[
                    raw(
                        tool="bandit",
                        rule="bandit/B105",
                        file=secret_path,
                        line=2,
                        snippet='DB_PASSWORD = "vibecheck-demo-password-123"',
                        metadata={"tool_confidence": "HIGH"},
                    )
                ],
            )
        ],
        library=library,
    )
    finding = result.findings[0]
    assert "vibecheck-demo-password-123" not in finding.snippet
    assert "vibecheck-demo-password-123" not in finding.fix_prompt
    assert "[REDACTED]" in finding.snippet
    assert "sk-ant-1234567890abcdefghijklmnop" not in finding.file
    assert "\x1b" not in finding.title
    assert "\n" not in finding.title
    assert "\x00" not in finding.plain_explanation
    assert "\n" not in finding.plain_explanation
    assert "\u2028" not in finding.what_could_happen
    assert "\n" not in finding.fix_prompt
    assert "vibecheck-demo-password-123" not in finding.plain_explanation


def test_check_association_duplicates_and_sanitization() -> None:
    library = make_library(
        {
            "ruff/A": rule_text(
                severity=Severity.FIX_NOW, confidence=Confidence.HIGH, category="shared"
            ),
            "bandit/B": rule_text(
                severity=Severity.FIX_SOON, confidence=Confidence.HIGH, category="shared"
            ),
            "bandit/C": rule_text(
                severity=Severity.MINOR, confidence=Confidence.POSSIBLE, category="unique"
            ),
        }
    )
    shared_raw = raw(rule="ruff/A", line=3, end_line=4)
    outcomes = [
        outcome(
            tool="ruff",
            status=CheckStatus.RAN,
            version="0.17.8",
            note="note kept",
            raw_findings=[shared_raw, shared_raw],
        ),
        outcome(
            tool="bandit",
            status=CheckStatus.FAILED,
            reason_code="partial_output",
            reason='Bad \x1b[31moutput\x1b[0m with TOKEN="rawsecretvalue123"\nline',
            version="1.9.4",
            raw_findings=[
                raw(tool="bandit", rule="bandit/B", line=4, end_line=5),
                raw(tool="bandit", rule="bandit/C", line=1),
                raw(tool="bandit", rule="bandit/C", line=1),
            ],
        ),
        outcome(
            tool="semgrep",
            status=CheckStatus.SKIPPED,
            reason_code="not_implemented_yet",
            reason="Not available yet.",
            raw_findings=[],
        ),
    ]

    result = merge_outcomes(outcomes, library=library)
    merged_shared = next(f for f in result.findings if f.sources == ["ruff/A", "bandit/B"])
    merged_unique = next(f for f in result.findings if f.rule == "bandit/C")

    assert len(result.findings) == 2
    assert len(result.checks) == 3

    ruff_check, bandit_check, semgrep_check = result.checks
    assert ruff_check.tool == "ruff"
    assert ruff_check.status is CheckStatus.RAN
    assert ruff_check.version == "0.17.8"
    assert ruff_check.note == "note kept"
    assert len(ruff_check.findings) == 1
    assert ruff_check.findings[0] is merged_shared

    assert bandit_check.status is CheckStatus.FAILED
    assert bandit_check.reason_code == "partial_output"
    assert "\x1b" not in bandit_check.reason
    assert "\n" not in bandit_check.reason
    assert "rawsecretvalue123" not in bandit_check.reason
    assert bandit_check.version == "1.9.4"
    assert [f.id for f in bandit_check.findings] == [merged_shared.id, merged_unique.id]
    # Unique merged Finding object per finding; duplicates in one check collapse.
    assert len(bandit_check.findings) == 2
    assert len({f.id for f in bandit_check.findings}) == 2
    assert bandit_check.findings[0] is ruff_check.findings[0]

    assert semgrep_check.status is CheckStatus.SKIPPED
    assert semgrep_check.findings == []


def test_placeholder_statuses_pass_through_merge() -> None:
    outcomes = [
        outcome(
            tool="eslint",
            status=CheckStatus.NOT_APPLICABLE,
            reason_code="no_javascript",
            reason="No JavaScript or TypeScript project files were found.",
        ),
        outcome(
            tool="own/C1",
            status=CheckStatus.SKIPPED,
            reason_code="not_implemented_yet",
            reason="This VibeCheck check is not available in this build yet.",
            kind=CheckKind.CHECK,
        ),
    ]
    result = merge_outcomes(outcomes, library=make_library({"ruff/F821": rule_text()}))
    assert result.findings == []
    assert result.warnings == []
    eslint, own = result.checks
    assert eslint.tool == "eslint"
    assert eslint.status is CheckStatus.NOT_APPLICABLE
    assert eslint.reason_code == "no_javascript"
    assert eslint.reason == "No JavaScript or TypeScript project files were found."
    assert eslint.kind is CheckKind.SCANNER
    assert own.tool == "own/C1"
    assert own.kind is CheckKind.CHECK
    assert own.status is CheckStatus.SKIPPED
    assert own.reason_code == "not_implemented_yet"


def test_merge_does_not_mutate_caller_inputs() -> None:
    library = make_library({"ruff/A": rule_text()})
    metadata = {"tool_confidence": "LOW"}
    first = raw(rule="ruff/A", line=1, metadata=metadata)
    second = raw(rule="ruff/A", line=1)
    raw_list = [first, second]
    outcomes = [outcome(tool="ruff", raw_findings=raw_list)]
    outcome_findings = outcomes[0].raw_findings

    result = merge_outcomes(outcomes, library=library)
    assert len(result.findings) == 1
    assert raw_list == [first, second]
    assert outcomes[0].raw_findings == [first, second]
    assert outcomes[0].raw_findings is outcome_findings
    assert first.metadata == {"tool_confidence": "LOW"}
    assert metadata == {"tool_confidence": "LOW"}
    assert outcomes[0].status is CheckStatus.RAN
    assert outcomes[0].reason == ""
    # Mutating merged output lists does not alter other check snapshots.
    result.checks[0].findings.append(replace(result.findings[0], id="vc-other"))
    assert outcomes[0].raw_findings == [first, second]
