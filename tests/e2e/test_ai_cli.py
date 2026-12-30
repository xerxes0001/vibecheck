"""End-to-end chaos coverage for the optional AI review path."""

from __future__ import annotations

import json
import re
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Self

import pytest

from vibecheck.ai.settings import API_KEY_ENV, BASE_URL_ENV, MODEL_ENV

FAKE_API_KEY = "sk-test-not-a-real-key"
MODEL_ASSIGNMENT_SECRET = "model-output-credential-1234567890"
MODEL_PROVIDER_SECRET = "sk-proj-abcdefghijklmnopqrstuvwx1234567890"


def _project_raw_secret(project: Path) -> str:
    source = (project / "app.py").read_text(encoding="utf-8")
    match = re.search(r'API_KEY = "([^"]+)"', source)
    assert match is not None
    return match.group(1)


def _candidate(**overrides: object) -> dict[str, object]:
    candidate: dict[str, object] = {
        "slug": "missing-auth-check",
        "category": "auth",
        "title": "The handler does not check who is calling it",
        "severity": "fix_soon",
        "file": "app.py",
        "line": 4,
        "end_line": 4,
        "snippet": "def handler():",
        "explanation": "The handler can be invoked by any caller.",
        "impact": "Anybody can trigger the handler.",
        "remediation": "Add an authorization check before doing the work.",
    }
    candidate.update(overrides)
    return candidate


class _ChaosHandler(BaseHTTPRequestHandler):
    server: _ChaosServer

    def log_message(self, format: str, *args: object) -> None:
        return

    def do_POST(self) -> None:
        _ = self.path
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        self.server.request_count += 1

        if self.server.status != 200:
            encoded = json.dumps(
                {"error": f"provider rejected {FAKE_API_KEY}"}
            ).encode("utf-8")
            self.send_response(self.server.status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)
            return

        envelope = {
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": self.server.content,
                    },
                    "finish_reason": "stop",
                }
            ]
        }
        encoded = json.dumps(envelope).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        try:
            if self.server.delay_seconds:
                midpoint = len(encoded) // 2
                self.wfile.write(encoded[:midpoint])
                self.wfile.flush()
                time.sleep(self.server.delay_seconds)
                self.wfile.write(encoded[midpoint:])
            else:
                self.wfile.write(encoded)
        except (BrokenPipeError, ConnectionResetError):
            return


class _ChaosServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, *, status: int = 200, content: str = "", delay: float = 0.0):
        super().__init__(("127.0.0.1", 0), _ChaosHandler)
        self.status = status
        self.content = content
        self.delay_seconds = delay
        self.request_count = 0


class _RunningChaosServer:
    def __init__(self, *, status: int = 200, content: str = "", delay: float = 0.0):
        self._server = _ChaosServer(status=status, content=content, delay=delay)
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    @property
    def request_count(self) -> int:
        return self._server.request_count

    def __enter__(self) -> Self:
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)


def _ai_env(base_url: str) -> dict[str, str]:
    return {
        BASE_URL_ENV: base_url,
        API_KEY_ENV: FAKE_API_KEY,
        MODEL_ENV: "fake-model",
    }


def _static_findings(report: dict) -> list[str]:
    return sorted(
        json.dumps(item, sort_keys=True)
        for item in report["findings"]
        if item["tool"] != "ai"
    )


def _run_baseline(run_cli, project: Path, tmp_path: Path) -> dict:
    path = tmp_path / "baseline.json"
    result = run_cli(
        "scan",
        project,
        "--no-cache",
        "--fail-on",
        "none",
        "--json",
        path,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(path.read_text(encoding="utf-8"))


def _run_ai(
    run_cli,
    project: Path,
    tmp_path: Path,
    env: dict[str, str],
    *extra_args: object,
) -> tuple[dict, str]:
    path = tmp_path / "ai.json"
    result = run_cli(
        "scan",
        project,
        "--no-cache",
        "--fail-on",
        "none",
        "--ai",
        "--json",
        path,
        *extra_args,
        env=env,
    )
    assert result.returncode == 0, result.stderr
    output = path.read_text(encoding="utf-8")
    return json.loads(output), result.stdout + result.stderr + output


def _assert_static_integrity(report: dict, baseline: dict) -> None:
    assert _static_findings(report) == _static_findings(baseline)
    assert report["readiness"] == baseline["readiness"]


def _assert_no_secret_leak(output: str, project: Path) -> None:
    assert _project_raw_secret(project) not in output
    assert FAKE_API_KEY not in output
    assert MODEL_ASSIGNMENT_SECRET not in output
    assert MODEL_PROVIDER_SECRET not in output


def test_fenced_preamble_response_merges_without_touching_static_report(
    run_cli, integration_fixtures, tmp_path
):
    project = integration_fixtures / "ai-project"
    baseline = _run_baseline(run_cli, project, tmp_path)
    content = (
        "Here is the strict review:\n\n```json\n"
        + json.dumps({"findings": [_candidate()]})
        + "\n```\n\nReview complete."
    )

    with _RunningChaosServer(content=content) as server:
        report, output = _run_ai(
            run_cli,
            project,
            tmp_path,
            _ai_env(server.base_url),
        )
        assert server.request_count == 1

    _assert_static_integrity(report, baseline)
    assert report["ai"]["status"] == "completed"
    assert [item["tool"] for item in report["findings"] if item["tool"] == "ai"] == ["ai"]
    _assert_no_secret_leak(output, project)


@pytest.mark.parametrize(
    ("status", "content", "expected_reason"),
    [
        (401, "", "api key"),
        (429, "", "rate limit"),
        (502, "", "temporarily unavailable"),
        (503, "", "temporarily unavailable"),
        (200, f"not valid json {FAKE_API_KEY}", "not valid json"),
    ],
)
def test_transport_and_protocol_failures_keep_static_report(
    run_cli,
    integration_fixtures,
    tmp_path,
    status,
    content,
    expected_reason,
):
    project = integration_fixtures / "ai-project"
    baseline = _run_baseline(run_cli, project, tmp_path)

    with _RunningChaosServer(status=status, content=content) as server:
        report, output = _run_ai(
            run_cli,
            project,
            tmp_path,
            _ai_env(server.base_url),
        )
        assert server.request_count == 1

    _assert_static_integrity(report, baseline)
    assert report["ai"]["status"] == "failed"
    assert expected_reason in report["ai"]["reason"].lower()
    assert not [item for item in report["findings"] if item["tool"] == "ai"]
    _assert_no_secret_leak(output, project)


def test_slow_stream_timeout_keeps_static_report(
    run_cli, integration_fixtures, tmp_path
):
    project = integration_fixtures / "ai-project"
    baseline = _run_baseline(run_cli, project, tmp_path)
    config = tmp_path / "vibecheck.toml"
    config.write_text("[ai]\ntimeout_seconds = 0.1\n", encoding="utf-8")
    content = json.dumps({"findings": [_candidate()]})

    with _RunningChaosServer(content=content, delay=0.4) as server:
        report, output = _run_ai(
            run_cli,
            project,
            tmp_path,
            _ai_env(server.base_url),
            "--config",
            config,
        )
        assert server.request_count == 1

    _assert_static_integrity(report, baseline)
    assert report["ai"]["status"] == "failed"
    assert "timed out" in report["ai"]["reason"].lower()
    _assert_no_secret_leak(output, project)


def test_unreachable_local_endpoint_keeps_static_report(
    run_cli, integration_fixtures, tmp_path
):
    project = integration_fixtures / "ai-project"
    baseline = _run_baseline(run_cli, project, tmp_path)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]

    report, output = _run_ai(
        run_cli,
        project,
        tmp_path,
        _ai_env(f"http://127.0.0.1:{port}/v1"),
    )

    _assert_static_integrity(report, baseline)
    assert report["ai"]["status"] == "failed"
    assert "unreachable" in report["ai"]["reason"].lower()
    _assert_no_secret_leak(output, project)


def test_adversarial_candidates_are_rejected_and_model_secrets_redacted(
    run_cli, integration_fixtures, tmp_path
):
    project = integration_fixtures / "ai-project"
    baseline = _run_baseline(run_cli, project, tmp_path)
    candidates = [
        _candidate(slug="unknown-severity", severity="catastrophic"),
        _candidate(slug="outside-snapshot", file="../app.py"),
        _candidate(
            slug="redacted-output",
            title=f"Model echoed {MODEL_PROVIDER_SECRET}",
            snippet=f'TOKEN = "{MODEL_ASSIGNMENT_SECRET}"',
            explanation=f"Returned secret: {MODEL_PROVIDER_SECRET}",
            impact=f'Copied TOKEN = "{MODEL_ASSIGNMENT_SECRET}".',
        ),
    ]
    content = json.dumps({"findings": candidates})

    with _RunningChaosServer(content=content) as server:
        report, output = _run_ai(
            run_cli,
            project,
            tmp_path,
            _ai_env(server.base_url),
        )
        assert server.request_count == 1

    _assert_static_integrity(report, baseline)
    assert report["ai"]["status"] == "completed"
    assert "2 rejected" in report["ai"]["reason"]
    ai_findings = [item for item in report["findings"] if item["tool"] == "ai"]
    assert len(ai_findings) == 1
    assert ai_findings[0]["rule"] == "redacted-output"
    _assert_no_secret_leak(output, project)