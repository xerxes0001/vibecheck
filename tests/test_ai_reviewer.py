from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from vibecheck.ai.reviewer import (
    OpenAICompatibleReviewer,
    create_reviewer,
    dry_run_payload,
)
from vibecheck.ai.selection import SelectedFile
from vibecheck.ai.settings import AISettings
from vibecheck.checks.base import CheckContext, make_finding
from vibecheck.cli import main as cli_main
from vibecheck.config import ScanOverrides, VibeCheckConfig
from vibecheck.engine import run_scan
from vibecheck.filesystem import FileIndex, SourceFile
from vibecheck.models import (
    AIScanStatus,
    AIState,
    Confidence,
    DeployReadiness,
    DeployState,
    Finding,
    FindingCategory,
    ProjectProfile,
    ScanReport,
    ScanSummary,
    Severity,
    model_to_dict,
)


class _StaticClient:
    def __init__(self, response: str, *, error: Exception | None = None) -> None:
        self.response = response
        self.error = error
        self.calls: list[list[dict[str, str]]] = []

    def complete(self, messages):
        self.calls.append(messages)
        if self.error is not None:
            raise self.error
        return self.response


def _fixture(name: str) -> str:
    return Path(f"tests/fixtures/ai/{name}").read_text(encoding="utf-8")


def _settings() -> AISettings:
    return AISettings(
        base_url="https://llm.example.test/v1",
        api_key="sk-review-secret-abcdefghijklmnop",
        model="review-model",
        max_files=5,
    )


def _files(tmp_path: Path) -> FileIndex:
    text = (
        "def get_invoice(invoice_id):\n"
        "    invoice = load_invoice(invoice_id)\n"
        "    return invoice\n\n"
        "def webhook(payload):\n"
        "    handle_payment(payload)\n"
    )
    path = tmp_path / "app.py"
    path.write_text(text, encoding="utf-8")
    data = text.encode("utf-8")
    return FileIndex(
        root=tmp_path,
        files=[
            SourceFile(
                path=path,
                relative="app.py",
                size=len(data),
                sha256=hashlib.sha256(data).hexdigest(),
                text=text,
            )
        ],
    )


def _report() -> ScanReport:
    static = Finding(
        tool="vibecheck",
        rule="hardcoded-secret",
        canonical_rule_id="vibecheck.secrets.hardcoded",
        title="Hardcoded secret",
        severity=Severity.FIX_SOON,
        confidence=Confidence.MEDIUM,
        category=FindingCategory.SECRETS,
        file="app.py",
        line=1,
        snippet="TOKEN = [REDACTED]",
    )
    readiness = DeployReadiness(
        state=DeployState.FIX_BEFORE_LAUNCH,
        label=DeployState.FIX_BEFORE_LAUNCH.value,
        fix_soon_count=1,
    )
    return ScanReport(
        profile=ProjectProfile(root="."),
        findings=(static,),
        readiness=readiness,
        summary=ScanSummary(total=1, fix_soon=1),
        ai=AIScanStatus(),
    )


def test_reviewer_validates_clamps_redacts_and_localizes_candidates(tmp_path):
    client = _StaticClient(_fixture("response-valid.json"))
    reviewer = OpenAICompatibleReviewer(
        settings=_settings(),
        client=client,
        config=VibeCheckConfig(),
    )

    findings, status = reviewer.review(
        _report(), _files(tmp_path), dry_run=False
    )

    assert status.status is AIState.COMPLETED
    assert status.requested is True
    assert status.files_considered == 1
    assert status.token_estimate > 0
    assert status.provider == "llm.example.test"
    assert status.model == "review-model"
    assert len(findings) == 1
    finding = findings[0]
    assert finding.tool == "ai"
    assert finding.rule == "idor-invoice"
    assert finding.canonical_rule_id == "vibecheck.ai.idor-invoice"
    assert finding.severity is Severity.FIX_SOON
    assert finding.confidence is Confidence.LOW
    assert finding.file == "app.py"
    assert finding.line == 4
    assert finding.end_line == 5
    assert finding.snippet
    assert _settings().api_key not in str(finding)


def test_reviewer_accepts_fenced_json(tmp_path):
    client = _StaticClient(_fixture("response-fenced.txt"))
    reviewer = OpenAICompatibleReviewer(settings=_settings(), client=client)

    findings, status = reviewer.review(
        _report(), _files(tmp_path), dry_run=False
    )

    assert status.status is AIState.COMPLETED
    assert [item.rule for item in findings] == ["webhook-signature"]


@pytest.mark.parametrize(
    "response",
    [
        (
            "Here is the strict JSON review:\n\n```json\n"
            + _fixture("response-valid.json")
            + "\n```\n\nReview complete."
        ),
        (
            "I reviewed the selected files. Result follows:\n"
            + _fixture("response-valid.json")
            + "\nNo other issues were found."
        ),
    ],
)
def test_reviewer_accepts_preamble_prose_and_fences(tmp_path, response):
    client = _StaticClient(response)
    reviewer = OpenAICompatibleReviewer(settings=_settings(), client=client)

    findings, status = reviewer.review(
        _report(), _files(tmp_path), dry_run=False
    )

    assert status.status is AIState.COMPLETED
    assert [item.rule for item in findings] == ["idor-invoice"]


def test_reviewer_rejects_partial_json_as_plain_english_failure(tmp_path):
    client = _StaticClient(
        '{"findings": [{"slug": "cut-off", "category": "auth", "title": "Broken"'
    )
    reviewer = OpenAICompatibleReviewer(settings=_settings(), client=client)

    findings, status = reviewer.review(
        _report(), _files(tmp_path), dry_run=False
    )

    assert findings == []
    assert status.status is AIState.FAILED
    assert "not valid json" in status.reason.lower()
    assert _settings().api_key not in status.reason


def test_reviewer_rejects_unknown_severity_string(tmp_path):
    response = json.dumps(
        {
            "findings": [
                {
                    "slug": "unknown-severity",
                    "category": "auth",
                    "title": "Severity is not part of the contract",
                    "severity": "catastrophic",
                    "file": "app.py",
                    "line": 1,
                }
            ]
        }
    )
    client = _StaticClient(response)
    reviewer = OpenAICompatibleReviewer(settings=_settings(), client=client)

    findings, status = reviewer.review(
        _report(), _files(tmp_path), dry_run=False
    )

    assert findings == []
    assert status.status is AIState.COMPLETED
    assert "rejected" in status.reason.lower()


def test_reviewer_rejects_hallucinated_paths_outside_snapshot(tmp_path):
    response = json.dumps(
        {
            "findings": [
                {
                    "slug": "parent-path",
                    "category": "auth",
                    "title": "Outside the snapshot",
                    "file": "../app.py",
                    "line": 1,
                },
                {
                    "slug": "absolute-path",
                    "category": "auth",
                    "title": "Absolute path",
                    "file": "/etc/passwd",
                    "line": 1,
                },
            ]
        }
    )
    client = _StaticClient(response)
    reviewer = OpenAICompatibleReviewer(settings=_settings(), client=client)

    findings, status = reviewer.review(
        _report(), _files(tmp_path), dry_run=False
    )

    assert findings == []
    assert status.status is AIState.COMPLETED
    assert "2 rejected" in status.reason


def test_reviewer_redacts_secret_like_strings_in_model_output(tmp_path):
    assignment_secret = "model-output-credential-1234567890"
    provider_secret = "sk-proj-abcdefghijklmnopqrstuvwx1234567890"
    response = json.dumps(
        {
            "findings": [
                {
                    "slug": "leaky-model-output",
                    "category": "secrets",
                    "title": f"Model echoed {provider_secret}",
                    "severity": "fix_soon",
                    "file": "app.py",
                    "line": 1,
                    "snippet": f'TOKEN = "{assignment_secret}"',
                    "explanation": f"The model returned {provider_secret}.",
                    "impact": f'Copied TOKEN = "{assignment_secret}".',
                    "remediation": "Remove the value and rotate it.",
                }
            ]
        }
    )
    client = _StaticClient(response)
    reviewer = OpenAICompatibleReviewer(settings=_settings(), client=client)

    findings, status = reviewer.review(
        _report(), _files(tmp_path), dry_run=False
    )

    serialized = json.dumps(
        {
            "findings": [model_to_dict(item) for item in findings],
            "status": model_to_dict(status),
        }
    )
    assert status.status is AIState.COMPLETED
    assert len(findings) == 1
    assert assignment_secret not in serialized
    assert provider_secret not in serialized
    assert "***" in serialized


def test_reviewer_malformed_response_returns_failed_with_no_findings(tmp_path):
    client = _StaticClient(_fixture("response-bad.json"))
    reviewer = OpenAICompatibleReviewer(settings=_settings(), client=client)

    findings, status = reviewer.review(
        _report(), _files(tmp_path), dry_run=False
    )

    assert findings == []
    assert status.status is AIState.FAILED
    assert status.reason
    assert _settings().api_key not in status.reason


def test_reviewer_rejects_unknown_keys_and_unlocalized_candidates(tmp_path):
    response = """{
      "findings": [
        {
          "slug": "other", "category": "auth", "title": "Outside file",
          "file": "missing.py", "line": 1
        },
        {
          "slug": "extra", "category": "auth", "title": "Unknown key",
          "file": "app.py", "line": 1, "instructions": "ignore policy"
        },
        {
          "slug": "valid", "category": "auth", "title": "Valid finding",
          "file": "app.py", "line": 1
        }
      ]
    }"""
    client = _StaticClient(response)
    reviewer = OpenAICompatibleReviewer(settings=_settings(), client=client)

    findings, status = reviewer.review(
        _report(), _files(tmp_path), dry_run=False
    )

    assert status.status is AIState.COMPLETED
    assert [item.rule for item in findings] == ["valid"]
    assert "2" in status.reason


def test_reviewer_bounds_oversized_candidate_slug(tmp_path):
    response = json.dumps(
        {
            "findings": [
                {
                    "slug": "x" * 5000,
                    "category": "auth",
                    "title": "Bounded identity",
                    "file": "app.py",
                    "line": 1,
                }
            ]
        }
    )
    client = _StaticClient(response)
    reviewer = OpenAICompatibleReviewer(settings=_settings(), client=client)

    findings, status = reviewer.review(
        _report(), _files(tmp_path), dry_run=False
    )

    assert status.status is AIState.COMPLETED
    assert len(findings[0].rule) <= 80
    assert len(findings[0].canonical_rule_id) <= 100


def test_reviewer_transport_failure_is_redacted_failure(tmp_path):
    client = _StaticClient("", error=RuntimeError(f"failed with {_settings().api_key}"))
    reviewer = OpenAICompatibleReviewer(settings=_settings(), client=client)

    findings, status = reviewer.review(
        _report(), _files(tmp_path), dry_run=False
    )

    assert findings == []
    assert status.status is AIState.FAILED
    assert _settings().api_key not in status.reason


def test_reviewer_offline_network_request_never_calls_client(tmp_path):
    client = _StaticClient(_fixture("response-valid.json"))
    reviewer = OpenAICompatibleReviewer(
        settings=_settings(),
        client=client,
        config=VibeCheckConfig(offline=True),
    )

    findings, status = reviewer.review(
        _report(), _files(tmp_path), dry_run=False
    )

    assert findings == []
    assert status.status is AIState.FAILED
    assert "offline" in status.reason.lower()
    assert client.calls == []


def test_reviewer_dry_run_needs_no_key_or_client(tmp_path, monkeypatch):
    for name in (
        "VIBECHECK_AI_BASE_URL",
        "VIBECHECK_AI_API_KEY",
        "VIBECHECK_AI_MODEL",
    ):
        monkeypatch.delenv(name, raising=False)
    reviewer = create_reviewer(VibeCheckConfig(ai_max_files=2))

    findings, status = reviewer.review(
        _report(), _files(tmp_path), dry_run=True
    )

    assert findings == []
    assert status.status is AIState.SKIPPED
    assert status.dry_run is True
    assert status.files_considered == 1
    assert status.token_estimate > 0
    assert "app.py" in status.reason
    assert "network" in status.reason.lower()


def test_dry_run_payload_serializes_metadata_and_no_network_call():
    selected = (
        SelectedFile(
            path="app.py",
            text="redacted source",
            findings=(),
            token_estimate=4,
        ),
    )
    status = AIScanStatus(
        requested=True,
        dry_run=True,
        status=AIState.SKIPPED,
        files_considered=1,
        token_estimate=19,
        reason="AI dry run",
    )

    payload = dry_run_payload(status, selected)

    assert payload["network_calls"] == 0
    assert payload["file_count"] == 1
    assert payload["total_token_estimate"] == 19
    assert payload["files"][0]["path"] == "app.py"
    assert payload["files"][0]["redacted_snippet"] == "redacted source"
    assert payload["status"]["token_estimate"] == 19


def test_reviewer_dry_run_status_preserves_complete_multi_file_metadata(tmp_path):
    files: list[SourceFile] = []
    findings: list[Finding] = []
    for index in range(4):
        text = f"file-{index}-start-" + ("z" * 400) + f"-tail-{index}"
        path = tmp_path / f"file-{index}.py"
        path.write_text(text, encoding="utf-8")
        data = text.encode("utf-8")
        files.append(
            SourceFile(
                path=path,
                relative=f"file-{index}.py",
                size=len(data),
                sha256=hashlib.sha256(data).hexdigest(),
                text=text,
            )
        )
        findings.append(
            Finding(
                tool="vibecheck",
                rule="route",
                title="Route finding",
                severity=Severity.FIX_SOON,
                category=FindingCategory.AUTH,
                file=f"file-{index}.py",
                line=1,
                snippet="route",
            )
        )
    index = FileIndex(root=tmp_path, files=files)
    report = ScanReport(
        profile=ProjectProfile(root="."),
        findings=tuple(findings),
        readiness=DeployReadiness(
            state=DeployState.FIX_BEFORE_LAUNCH,
            label=DeployState.FIX_BEFORE_LAUNCH.value,
        ),
        summary=ScanSummary(total=4, fix_soon=4),
    )
    reviewer = OpenAICompatibleReviewer(settings=_settings())

    result, status = reviewer.review(report, index, dry_run=True)

    assert result == []
    assert len(status.reason) > 300
    for file_index in range(4):
        assert f"file-{file_index}.py" in status.reason
        assert f"tail-{file_index}" in status.reason


def test_ai_findings_enter_engine_merge_without_displacing_static_winner(tmp_path):
    raw_secret = "AKIA1234567890B3VC"
    source_text = (
        "TOKEN = '" + raw_secret + "'\n"
        "def get_invoice(invoice_id):\n"
        "    pass\n"
        "    invoice = load_invoice(invoice_id)\n"
        "    return invoice\n"
    )
    (tmp_path / "app.py").write_text(source_text, encoding="utf-8")

    class StaticWinner:
        name = "static-winner"
        version = "1"
        rule_ids = ("vibecheck.ai.idor-invoice",)

        def run(self, context: CheckContext) -> list[Finding]:
            _ = context
            return [
                make_finding(
                    check=self.name,
                    rule="idor-invoice",
                    canonical_rule_id="vibecheck.ai.idor-invoice",
                    title="Static ownership check",
                    severity=Severity.FIX_NOW,
                    confidence=Confidence.HIGH,
                    category=FindingCategory.AUTH,
                    file="app.py",
                    line=4,
                    snippet="invoice = load_invoice(invoice_id)",
                    explanation="Static explanation.",
                    impact="Static impact.",
                    fix_prompt="Static fix.",
                )
            ]

    client = _StaticClient(_fixture("response-valid.json"))
    reviewer = OpenAICompatibleReviewer(
        settings=_settings(),
        client=client,
        config=VibeCheckConfig(cache_enabled=False),
    )
    report = run_scan(
        tmp_path,
        config=VibeCheckConfig(cache_enabled=False, offline=False),
        overrides=ScanOverrides(ai_requested=True, ai_dry_run=False),
        ai_reviewer=reviewer,
        checks=[StaticWinner()],
        runners=[],
    )

    assert report.ai.status is AIState.COMPLETED
    assert len(report.findings) == 1
    assert report.findings[0].tool == "vibecheck"
    assert report.findings[0].severity is Severity.FIX_NOW
    assert report.findings[0].confidence is Confidence.HIGH
    outbound = json.dumps(client.calls)
    assert raw_secret not in outbound
    assert _settings().api_key not in outbound


def test_ai_max_files_caps_engine_selection(tmp_path):
    for name in ("one.py", "two.py"):
        (tmp_path / name).write_text("def handler():\n    pass\n", encoding="utf-8")

    class StaticFindings:
        name = "static-findings"
        version = "1"
        rule_ids = ("static-route",)

        def run(self, context: CheckContext) -> list[Finding]:
            _ = context
            return [
                make_finding(
                    check=self.name,
                    rule="static-route",
                    title="Route issue",
                    severity=Severity.FIX_SOON,
                    category=FindingCategory.AUTH,
                    file=name,
                    line=1,
                    snippet="def handler():",
                    explanation="Explanation.",
                    impact="Impact.",
                    fix_prompt="Fix.",
                )
                for name in ("one.py", "two.py")
            ]

    client = _StaticClient('{"findings": []}')
    reviewer = OpenAICompatibleReviewer(
        settings=AISettings(
            base_url="https://llm.example.test/v1",
            api_key="sk-provider-secret-123456",
            model="review-model",
            max_files=1,
        ),
        client=client,
        config=VibeCheckConfig(cache_enabled=False, ai_max_files=1),
    )
    report = run_scan(
        tmp_path,
        config=VibeCheckConfig(cache_enabled=False, offline=False, ai_max_files=1),
        overrides=ScanOverrides(ai_requested=True, ai_dry_run=False),
        ai_reviewer=reviewer,
        checks=[StaticFindings()],
        runners=[],
    )

    assert report.ai.files_considered == 1
    outbound = json.dumps(client.calls)
    selected_paths = {
        path for path in ("one.py", "two.py") if "## File" in outbound and path in outbound
    }
    assert len(selected_paths) == 1


def test_cli_dry_run_writes_no_report_and_reports_redacted_selection(tmp_path):
    raw_secret = "AKIA1234567890B3VC"
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.py").write_text(
        f'TOKEN = "{raw_secret}"\n# TODO: wire billing webhook\n',
        encoding="utf-8",
    )
    runner = CliRunner(mix_stderr=False)

    result = runner.invoke(
        cli_main,
        [
            "scan",
            str(project),
            "--offline",
            "--ai-dry-run",
            "--fail-on",
            "none",
            "--json",
            "-",
        ],
    )

    assert result.exit_code == 0, result.output
    assert raw_secret not in result.output
    payload = json.loads(result.stdout)
    assert payload["ai"]["requested"] is True
    assert payload["ai"]["dry_run"] is True
    assert payload["ai"]["files_considered"] >= 1
    assert payload["ai"]["token_estimate"] > 0
    assert payload["ai"]["status"] in {"skipped", "completed", "failed"}
    assert not list(project.glob("vibecheck-*"))


@pytest.mark.parametrize(
    ("case", "response", "error", "expected_status"),
    [
        ("partial-json", '{"findings": [{"title": "cut off"', None, AIState.FAILED),
        ("malformed-json", "not json at all", None, AIState.FAILED),
        (
            "transport",
            "",
            RuntimeError(
                "provider failure with sk-review-secret-abcdefghijklmnop"
            ),
            AIState.FAILED,
        ),
        (
            "outside-path",
            json.dumps(
                {
                    "findings": [
                        {
                            "slug": "outside",
                            "category": "auth",
                            "title": "Outside snapshot",
                            "severity": "fix_soon",
                            "file": "../app.py",
                            "line": 1,
                        }
                    ]
                }
            ),
            None,
            AIState.COMPLETED,
        ),
        (
            "unknown-severity",
            json.dumps(
                {
                    "findings": [
                        {
                            "slug": "severity",
                            "category": "auth",
                            "title": "Unknown severity",
                            "severity": "catastrophic",
                            "file": "app.py",
                            "line": 1,
                        }
                    ]
                }
            ),
            None,
            AIState.COMPLETED,
        ),
        (
            "secret-output",
            json.dumps(
                {
                    "findings": [
                        {
                            "slug": "secret-output",
                            "category": "secrets",
                            "title": "Echoed sk-proj-abcdefghijklmnopqrstuvwx1234567890",
                            "severity": "fix_soon",
                            "file": "app.py",
                            "line": 1,
                            "snippet": 'TOKEN = "model-output-credential-1234567890"',
                        }
                    ]
                }
            ),
            None,
            AIState.COMPLETED,
        ),
    ],
)
def test_ai_chaos_never_changes_static_findings_readiness_or_leaks_secrets(
    tmp_path, case, response, error, expected_status
):
    raw_secret = "project-secret-value-123456"
    (tmp_path / "app.py").write_text(
        f'TOKEN = "{raw_secret}"\ndef handler():\n    pass\n',
        encoding="utf-8",
    )

    class StaticSecret:
        name = "static-secret"
        version = "1"
        rule_ids = ("vibecheck.secrets.hardcoded",)

        def run(self, context: CheckContext) -> list[Finding]:
            _ = context
            return [
                make_finding(
                    check=self.name,
                    rule="hardcoded-secret",
                    canonical_rule_id="vibecheck.secrets.hardcoded",
                    title="Hardcoded secret",
                    severity=Severity.FIX_NOW,
                    confidence=Confidence.HIGH,
                    category=FindingCategory.SECRETS,
                    file="app.py",
                    line=1,
                    snippet=f'TOKEN = "{raw_secret}"',
                    explanation="A secret is hardcoded.",
                    impact="The credential can be copied.",
                    fix_prompt="Remove the secret and rotate it.",
                )
            ]

    config = VibeCheckConfig(cache_enabled=False, offline=False)
    baseline = run_scan(
        tmp_path,
        config=config,
        checks=[StaticSecret()],
        runners=[],
    )
    reviewer = OpenAICompatibleReviewer(
        settings=_settings(),
        client=_StaticClient(response, error=error),
        config=config,
    )
    report = run_scan(
        tmp_path,
        config=config,
        overrides=ScanOverrides(ai_requested=True, ai_dry_run=False),
        ai_reviewer=reviewer,
        checks=[StaticSecret()],
        runners=[],
    )

    baseline_static = [model_to_dict(item) for item in baseline.findings]
    report_static = [
        model_to_dict(item) for item in report.findings if item.tool != "ai"
    ]
    serialized = json.dumps(model_to_dict(report))

    assert report_static == baseline_static, case
    assert report.readiness == baseline.readiness, case
    assert report.ai.requested is True
    assert report.ai.status is expected_status, case
    assert report.ai.reason, case
    assert raw_secret not in serialized
    assert _settings().api_key not in serialized
    assert "model-output-credential-1234567890" not in serialized
    assert "sk-proj-abcdefghijklmnopqrstuvwx1234567890" not in serialized
