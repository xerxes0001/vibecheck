"""Tests for the v2.1 ``vibecheck map`` command and ``scan --lens`` wiring."""

from __future__ import annotations

import dataclasses
import json
import sys
import types
from pathlib import Path

import pytest
from click.testing import CliRunner

from vibecheck.cli import main
from vibecheck.graph import build_graph
from vibecheck.models import (
    DeployReadiness,
    DeployState,
    Finding,
    ScanSummary,
    Severity,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "map_cli"
SAMPLE = FIXTURES / "sample-app"
DEMO_FIXTURE = FIXTURES / "messy-app"
DEMO_HTML = Path(__file__).resolve().parent.parent / "docs" / "demo" / "messy-app-map.html"
BAD_CONFIG = (
    Path(__file__).resolve().parent / "fixtures" / "core" / "bad-config.toml"
)
CI_ENV_VARS = (
    "CI",
    "GITHUB_ACTIONS",
    "GITLAB_CI",
    "BUILDKITE",
    "CIRCLECI",
    "JENKINS_URL",
    "TEAMCITY_VERSION",
)


def invoke(*args: str):
    return CliRunner().invoke(main, list(args))


def invoke_export(*args: str):
    # Click 8.1 merges stderr into stdout by default, unlike a shell pipeline.
    return CliRunner(mix_stderr=False).invoke(main, ["map", str(SAMPLE), *args])


@pytest.fixture(autouse=True)
def no_external_runners(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("vibecheck.engine.default_runners", lambda: ())
    for name in CI_ENV_VARS:
        monkeypatch.delenv(name, raising=False)


def _snapshot(root: Path) -> dict[str, tuple[int, int]]:
    return {
        str(path.relative_to(root)): (path.stat().st_size, path.stat().st_mtime_ns)
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def _fake_bundle_defaults():
    return {
        "scan_summary": ScanSummary(),
        "readiness": DeployReadiness(
            state=DeployState.READY_TO_SHIP, label="READY TO SHIP"
        ),
        "detail": "auto",
    }


class FakeMapServices:
    """Installs minimal Wave 2A/2B module doubles and records every call."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, *, graph=None, findings=()):
        self.monkeypatch = monkeypatch
        self.graph = graph
        self.findings = tuple(findings)
        self.bundle_calls: list[dict] = []
        self.render_calls: list[dict] = []
        self.mermaid_calls: list[object] = []
        self.lens_values: list[tuple[str, ...]] = []

    def install(self) -> FakeMapServices:
        service = types.ModuleType("vibecheck.graph.service")

        def build_map_bundle(
            target, *, config=None, overrides=None, lens_selection=("all",)
        ):
            self.bundle_calls.append(
                {
                    "target": Path(target),
                    "config": config,
                    "overrides": overrides,
                    "lens_selection": tuple(lens_selection),
                }
            )
            graph = self.graph
            if graph is None:
                graph = build_graph(Path(target), config=config)
            return types.SimpleNamespace(
                graph=graph,
                findings=self.findings,
                lens_results=(),
                **_fake_bundle_defaults(),
            )

        service.build_map_bundle = build_map_bundle
        self.monkeypatch.setitem(sys.modules, "vibecheck.graph.service", service)

        lenses = types.ModuleType("vibecheck.lenses")

        class LensSelectionError(ValueError):
            pass

        known = ("architecture", "boundaries", "ops", "reliability")

        def parse_lens_selection(values):
            self.lens_values.append(tuple(values))
            selected: list[str] = []
            for raw in values:
                for chunk in str(raw).split(","):
                    name = chunk.strip()
                    if not name:
                        continue
                    if name == "all":
                        selected.extend(known)
                    elif name in known:
                        selected.append(name)
                    else:
                        raise LensSelectionError(f"unknown lens: {name}")
            return tuple(dict.fromkeys(sorted(selected)))

        lenses.LensSelectionError = LensSelectionError
        lenses.parse_lens_selection = parse_lens_selection
        self.monkeypatch.setitem(sys.modules, "vibecheck.lenses", lenses)

        mermaid = types.ModuleType("vibecheck.export.mermaid")

        def to_mermaid(graph, **kwargs):
            self.mermaid_calls.append(graph)
            return "flowchart LR\n%% vibecheck schema 2.1\n"

        mermaid.to_mermaid = to_mermaid
        self.monkeypatch.setitem(sys.modules, "vibecheck.export.mermaid", mermaid)

        map_html = types.ModuleType("vibecheck.report.map_html")

        def render_map_html(
            graph,
            *,
            findings=(),
            detail="auto",
            lens_selection=(),
            title="VibeCheck Architecture Map",
        ):
            self.render_calls.append(
                {
                    "graph": graph,
                    "findings": tuple(findings),
                    "detail": detail,
                    "lens_selection": tuple(lens_selection),
                    "title": title,
                }
            )
            return (
                "<!doctype html><html><body>"
                f"<div id='vc-map-root' data-detail='{detail}'></div>"
                "</body></html>"
            )

        map_html.render_map_html = render_map_html
        self.monkeypatch.setitem(sys.modules, "vibecheck.report.map_html", map_html)
        return self


@pytest.fixture
def fake_map_services(monkeypatch: pytest.MonkeyPatch) -> FakeMapServices:
    return FakeMapServices(monkeypatch).install()


def test_map_help_lists_every_contract_flag():
    top = invoke("--help")
    assert top.exit_code == 0
    assert "map" in top.stdout

    help_result = invoke("map", "--help")
    assert help_result.exit_code == 0
    for flag in (
        "--out",
        "--html",
        "--open",
        "--json",
        "--mermaid",
        "--detail",
        "--lens",
        "--offline",
        "--config",
        "--no-cache",
    ):
        assert flag in help_result.stdout


def test_map_json_and_mermaid_stdout(fake_map_services: FakeMapServices):
    result = invoke_export("--json", "-", "--lens", "ops")
    assert result.exit_code == 0
    assert "Architecture map:" in result.stderr
    payload = json.loads(result.stdout)
    assert payload["schema_version"] == "2.1"
    assert payload["nodes"]
    assert fake_map_services.bundle_calls[-1]["lens_selection"] == ("ops",)

    result = invoke_export("--mermaid", "-")
    assert result.exit_code == 0
    assert result.stdout == "flowchart LR\n%% vibecheck schema 2.1\n"
    assert "Architecture map:" in result.stderr
    assert fake_map_services.mermaid_calls


def test_map_usage_errors_exit_2(fake_map_services: FakeMapServices):
    double_stdout = invoke(
        "map", str(SAMPLE), "--json", "-", "--mermaid", "-"
    )
    assert double_stdout.exit_code == 2

    invalid_lens = invoke("map", str(SAMPLE), "--lens", "bogus")
    assert invalid_lens.exit_code == 2
    assert fake_map_services.bundle_calls == []

    out_dash = invoke("map", str(SAMPLE), "--out", "-")
    assert out_dash.exit_code == 2

    conflicting = invoke("map", str(SAMPLE), "--out", "-", "--html")
    assert conflicting.exit_code == 2

    bad_detail = invoke("map", str(SAMPLE), "--detail", "bogus")
    assert bad_detail.exit_code == 2

    missing = invoke("map", str(SAMPLE / "nope"))
    assert missing.exit_code == 2


def test_map_service_failure_exits_2(
    fake_map_services: FakeMapServices,
    monkeypatch: pytest.MonkeyPatch,
):
    service = sys.modules["vibecheck.graph.service"]

    def fail_service(*args, **kwargs):
        raise RuntimeError("map boom")

    monkeypatch.setattr(service, "build_map_bundle", fail_service)
    result = invoke("map", str(SAMPLE))
    assert result.exit_code == 2
    assert "map failed: map boom" in result.output


def test_map_renderer_failure_exits_2(
    fake_map_services: FakeMapServices,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
):
    map_html = sys.modules["vibecheck.report.map_html"]

    def fail_renderer(*args, **kwargs):
        raise RuntimeError("render boom")

    monkeypatch.setattr(map_html, "render_map_html", fail_renderer)
    result = invoke("map", str(SAMPLE), "--out", str(tmp_path / "map.html"))
    assert result.exit_code == 2
    assert "could not render HTML map: render boom" in result.output


def test_map_invalid_config_exits_2(fake_map_services: FakeMapServices):
    result = invoke("map", str(SAMPLE), "--config", str(BAD_CONFIG))
    assert result.exit_code == 2
    assert fake_map_services.bundle_calls == []


def test_map_writes_nothing_without_output_flags(fake_map_services: FakeMapServices):
    before = _snapshot(SAMPLE)
    result = invoke("map", str(SAMPLE), "--offline")
    after = _snapshot(SAMPLE)

    assert result.exit_code == 0
    assert before == after
    assert fake_map_services.render_calls == []


def test_map_out_writes_html(fake_map_services: FakeMapServices, tmp_path: Path):
    destination = tmp_path / "map.html"
    result = invoke("map", str(SAMPLE), "--out", str(destination))

    assert result.exit_code == 0
    assert destination.is_file()
    assert "vc-map-root" in destination.read_text(encoding="utf-8")
    assert fake_map_services.render_calls[-1]["detail"] == "auto"
    assert fake_map_services.render_calls[-1]["lens_selection"] == (
        "architecture",
        "boundaries",
        "ops",
        "reliability",
    )
    assert list(destination.parent.glob(".*.tmp")) == []


def test_map_html_writes_temp_outside_target_and_prints_hint(
    fake_map_services: FakeMapServices,
):
    before = _snapshot(SAMPLE)
    result = invoke("map", str(SAMPLE), "--html")

    assert result.exit_code == 0
    assert "HTML map:" in result.output
    html_path = None
    for line in result.output.splitlines():
        if line.startswith("HTML map:"):
            html_path = Path(line.split("HTML map:", 1)[1].strip())
    assert html_path is not None
    assert html_path.is_file()
    assert SAMPLE.resolve() not in html_path.resolve().parents
    assert html_path.resolve() not in SAMPLE.resolve().parents
    assert before == _snapshot(SAMPLE)
    html_path.unlink()


def test_map_open_probably_implies_html_but_never_opens_without_tty(
    fake_map_services: FakeMapServices, monkeypatch: pytest.MonkeyPatch
):
    opened: list[str] = []
    monkeypatch.setattr("webbrowser.open", lambda url, *a, **k: opened.append(url))

    result = invoke("map", str(SAMPLE), "--open")
    assert result.exit_code == 0
    assert "HTML map:" in result.output
    assert opened == []

    for line in result.output.splitlines():
        if line.startswith("HTML map:"):
            Path(line.split("HTML map:", 1)[1].strip()).unlink()


def test_map_open_opens_report_when_interactive(
    fake_map_services: FakeMapServices, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
    opened: list[str] = []
    monkeypatch.setattr("webbrowser.open", lambda url, *a, **k: opened.append(url))
    monkeypatch.setattr("vibecheck.cli._is_interactive_tty", lambda *a, **k: True)

    destination = tmp_path / "interactive.html"
    result = invoke("map", str(SAMPLE), "--out", str(destination), "--open")
    assert result.exit_code == 0
    assert opened == [destination.resolve().as_uri()]


def test_map_detail_option_reaches_the_renderer(
    fake_map_services: FakeMapServices, tmp_path: Path
):
    destination = tmp_path / "map.html"
    result = invoke(
        "map", str(SAMPLE), "--out", str(destination), "--detail", "clustered"
    )
    assert result.exit_code == 0
    assert fake_map_services.render_calls[-1]["detail"] == "clustered"

    result = invoke("map", str(SAMPLE), "--out", str(destination), "--detail", "full")
    assert result.exit_code == 0
    assert fake_map_services.render_calls[-1]["detail"] == "full"


def test_map_lens_defaults_to_all_and_accepts_repeatable_comma_values(
    fake_map_services: FakeMapServices,
):
    assert invoke("map", str(SAMPLE)).exit_code == 0
    assert fake_map_services.bundle_calls[-1]["lens_selection"] == (
        "architecture",
        "boundaries",
        "ops",
        "reliability",
    )

    result = invoke(
        "map", str(SAMPLE), "--lens", "ops", "--lens", "reliability,boundaries"
    )
    assert result.exit_code == 0
    assert fake_map_services.bundle_calls[-1]["lens_selection"] == (
        "boundaries",
        "ops",
        "reliability",
    )


def test_map_exits_zero_with_fix_now_findings_and_incomplete_graph(
    monkeypatch: pytest.MonkeyPatch,
):
    graph = build_graph(SAMPLE)
    graph = dataclasses.replace(graph, incomplete=True)
    finding = Finding(
        id="finding-1",
        tool="vibecheck",
        rule="client-direct-db-import",
        canonical_rule_id="vibecheck.lens.boundaries.client-direct-db-import",
        title="Client talks to the database",
        severity=Severity.FIX_NOW,
        file="src/web/api.ts",
        line=1,
    )
    fake = FakeMapServices(monkeypatch, graph=graph, findings=(finding,)).install()

    result = invoke_export("--json", "-", "--lens", "boundaries")

    assert result.exit_code == 0
    assert fake.bundle_calls
    payload = json.loads(result.stdout)
    assert payload["incomplete"] is True
    assert "The map is incomplete" in result.stderr


def test_map_output_io_errors_exit_2(
    fake_map_services: FakeMapServices, tmp_path: Path
):
    missing_parent = tmp_path / "missing" / "map.html"
    result = invoke("map", str(SAMPLE), "--out", str(missing_parent))
    assert result.exit_code == 2

    directory = tmp_path / "already"
    directory.mkdir()
    result = invoke("map", str(SAMPLE), "--out", str(directory))
    assert result.exit_code == 2

    result = invoke("map", str(SAMPLE), "--json", str(missing_parent))
    assert result.exit_code == 2


def test_scan_lens_option_defaults_to_none(
    monkeypatch: pytest.MonkeyPatch,
):
    calls: list[dict] = []

    def fake_run_scan(path, **kwargs):
        calls.append(kwargs)
        return types.SimpleNamespace(
            findings=(),
            summary=ScanSummary(),
            readiness=DeployReadiness(
                state=DeployState.READY_TO_SHIP, label="READY TO SHIP"
            ),
        )

    monkeypatch.setattr("vibecheck.cli.run_scan", fake_run_scan)
    result = invoke("scan", str(SAMPLE), "--offline", "--fail-on", "none")
    assert result.exit_code == 0
    assert calls
    assert "lenses" not in calls[-1]


def test_scan_lens_is_wired_to_the_engine(monkeypatch: pytest.MonkeyPatch):
    calls: list[dict] = []

    def fake_run_scan(path, **kwargs):
        calls.append(kwargs)
        return types.SimpleNamespace(
            findings=(),
            summary=ScanSummary(),
            readiness=DeployReadiness(
                state=DeployState.READY_TO_SHIP, label="READY TO SHIP"
            ),
        )

    monkeypatch.setattr("vibecheck.cli.run_scan", fake_run_scan)
    FakeMapServices(monkeypatch).install()
    result = invoke("scan", str(SAMPLE), "--offline", "--lens", "ops,reliability")
    assert result.exit_code == 0
    assert calls[-1]["lenses"] == ("ops", "reliability")

    result = invoke("scan", str(SAMPLE), "--offline", "--lens", "all")
    assert result.exit_code == 0
    assert calls[-1]["lenses"] == (
        "architecture",
        "boundaries",
        "ops",
        "reliability",
    )


def test_scan_invalid_lens_exits_2_before_scanning(monkeypatch: pytest.MonkeyPatch):
    called: list[bool] = []

    def fake_run_scan(path, **kwargs):
        called.append(True)
        raise AssertionError("scan must not run when the lens selection is invalid")

    monkeypatch.setattr("vibecheck.cli.run_scan", fake_run_scan)
    FakeMapServices(monkeypatch).install()
    result = invoke("scan", str(SAMPLE), "--offline", "--lens", "bogus")
    assert result.exit_code == 2
    assert called == []


def test_scan_without_lens_never_emits_lens_findings():
    result = invoke("scan", str(SAMPLE), "--offline", "--fail-on", "none", "--json", "-")
    assert result.exit_code == 0
    assert "vibecheck.lens." not in result.stdout


def test_docs_cover_v21_contract():
    root = Path(__file__).resolve().parent.parent
    map_doc = root / "docs" / "map.md"
    assert map_doc.is_file()
    content = map_doc.read_text(encoding="utf-8")
    for needle in (
        "vibecheck map",
        "--detail",
        "--lens",
        "--mermaid",
        "vibecheck_map",
        "vibecheck_trace_flow",
    ):
        assert needle in content

    readme = (root / "README.md").read_text(encoding="utf-8")
    assert "2.1" in readme
    changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "2.1.0" in changelog
    mcp_doc = (root / "docs" / "mcp.md").read_text(encoding="utf-8")
    assert "vibecheck_map" in mcp_doc
    assert "vibecheck_trace_flow" in mcp_doc

    for document in (content, mcp_doc):
        lowered = document.lower()
        assert "no network" in lowered


def test_demo_map_is_clean():
    assert DEMO_HTML.is_file()
    content = DEMO_HTML.read_text(encoding="utf-8")
    assert "vc-map-root" in content
    assert "flowchart" not in content
    assert "default-src 'none'" in content
    for forbidden in ("/root/", "/home/", "/tmp/", "http://", "https://", "AKIA"):
        assert forbidden not in content
    match = content.split('id="vc-map-data">', 1)
    assert len(match) == 2
    payload = json.loads(match[1].split("</script>", 1)[0])
    assert payload["graph"]["schema_version"] == "2.1"
    assert DEMO_FIXTURE.is_dir()
