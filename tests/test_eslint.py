"""Tests for the bundled ESLint runner."""

from __future__ import annotations

import json

import pytest

from vibecheck.models import ScannerState
from vibecheck.runners.base import resolve_binary
from vibecheck.runners.eslint import (
    BUNDLED_CONFIG,
    JS_EXTENSIONS,
    TS_EXTENSIONS,
    EslintRunner,
    _parse_eslint_output,
    _typescript_parser_path,
)

ESLINT_JSON = json.dumps(
    [
        {
            "filePath": "/project/app.js",
            "messages": [
                {
                    "ruleId": "no-eval",
                    "severity": 2,
                    "message": "`eval` can be harmful.",
                    "line": 3,
                    "column": 18,
                },
                {
                    "ruleId": "eqeqeq",
                    "severity": 1,
                    "message": "Expected '===' and instead saw '=='.",
                    "line": 8,
                    "column": 13,
                },
                {
                    "ruleId": "no-unused-vars",
                    "severity": 2,
                    "message": "'unused' is assigned a value but never used.",
                    "line": 21,
                    "column": 9,
                },
            ],
            "errorCount": 2,
            "warningCount": 1,
        }
    ]
)


def test_parser_maps_rules_to_severity_and_location():
    findings = _parse_eslint_output("/project", ESLINT_JSON)

    assert len(findings) == 3
    by_rule = {finding.rule: finding for finding in findings}

    assert by_rule["no-eval"].severity.value == "fix_now"
    assert by_rule["no-eval"].file == "app.js"
    assert by_rule["no-eval"].line == 3
    assert by_rule["no-eval"].tool == "eslint"
    assert by_rule["eqeqeq"].severity.value == "minor"
    assert "==" in by_rule["eqeqeq"].plain_explanation


def test_parser_keeps_a_plain_explanation_for_every_rule():
    for finding in _parse_eslint_output("/project", ESLINT_JSON):
        assert finding.plain_explanation
        assert finding.what_could_happen
        assert finding.fix_prompt


def test_empty_output_is_an_error_not_a_clean_result(tmp_path):
    import pytest

    with pytest.raises(ValueError):
        _parse_eslint_output(tmp_path, "")


def test_folder_without_javascript_is_skipped(tmp_path):
    (tmp_path / "readme.md").write_text("nothing here", encoding="utf-8")

    result = EslintRunner().run_with_status(tmp_path)

    assert result.status is ScannerState.SKIPPED
    assert result.findings == ()


def test_missing_binary_returns_missing_status(tmp_path):
    (tmp_path / "app.js").write_text("const a = 1;\n", encoding="utf-8")

    result = EslintRunner(binary="vibecheck-eslint-that-does-not-exist").run_with_status(tmp_path)

    assert result.status is ScannerState.MISSING


def test_parser_rejects_a_path_outside_the_target():
    import pytest

    payload = json.dumps(
        [
            {
                "filePath": "/elsewhere/app.js",
                "messages": [{"ruleId": "no-eval", "severity": 2, "message": "bad", "line": 1}],
            }
        ]
    )

    with pytest.raises(ValueError):
        _parse_eslint_output("/project", payload)


def test_browser_globals_are_not_reported_as_undefined(tmp_path):
    import pytest

    from vibecheck.runners.base import resolve_binary

    if resolve_binary("eslint") is None:
        pytest.skip("eslint is not installed")
    (tmp_path / "sw.js").write_text(
        "self.addEventListener('install', () => caches.open('v1'));\n"
        "const url = new URL('https://example.test');\n",
        encoding="utf-8",
    )

    result = EslintRunner().run_with_status(tmp_path)

    assert result.status is ScannerState.RAN
    assert not [f for f in result.findings if f.rule == "no-undef"]


def test_typescript_is_parsed_when_a_parser_is_installed(tmp_path):
    import pytest

    from vibecheck.runners.base import resolve_binary
    from vibecheck.runners.eslint import _typescript_parser_path

    if resolve_binary("eslint") is None:
        pytest.skip("eslint is not installed")
    if _typescript_parser_path(resolve_binary("eslint")) is None:
        pytest.skip("a TypeScript parser is not installed")
    (tmp_path / "app.ts").write_text(
        "interface User { name: string }\n"
        "const u: User = { name: 'x' };\n"
        "export { u };\n",
        encoding="utf-8",
    )

    result = EslintRunner().run_with_status(tmp_path)

    assert result.status is ScannerState.RAN
    assert not [f for f in result.findings if f.rule == "parse-error"]


def test_typescript_files_are_skipped_without_a_parser(monkeypatch, tmp_path):
    import pytest

    from vibecheck.runners.base import resolve_binary

    if resolve_binary("eslint") is None:
        pytest.skip("eslint is not installed")
    monkeypatch.setattr(
        "vibecheck.runners.eslint._typescript_parser_path", lambda _binary: None
    )
    (tmp_path / "app.ts").write_text(
        "interface User { name: string }\nexport type X = User;\n", encoding="utf-8"
    )

    result = EslintRunner().run_with_status(tmp_path)

    assert result.status is ScannerState.SKIPPED
    assert "TypeScript" in result.reason
    assert "parser" in result.reason


def _require_eslint() -> None:
    if resolve_binary("eslint") is None:
        pytest.skip("eslint is not installed")


def _require_typescript_parser() -> None:
    _require_eslint()
    if _typescript_parser_path(resolve_binary("eslint")) is None:
        pytest.skip("a TypeScript parser is not installed")


def test_supported_extensions_cover_modern_javascript_and_typescript():
    assert JS_EXTENSIONS == frozenset(
        {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"}
    )
    assert TS_EXTENSIONS == frozenset({".ts", ".tsx", ".mts", ".cts"})


def test_bundled_config_covers_every_supported_extension():
    config_text = BUNDLED_CONFIG.read_text(encoding="utf-8")

    for extension in (
        ".js",
        ".mjs",
        ".cjs",
        ".jsx",
        ".ts",
        ".tsx",
        ".mts",
        ".cts",
    ):
        assert f"**/*{extension}" in config_text


def test_mts_and_cts_files_are_parsed_with_a_typescript_parser(tmp_path):
    _require_typescript_parser()
    (tmp_path / "module.mts").write_text(
        "export const count: number = 1;\n", encoding="utf-8"
    )
    (tmp_path / "legacy.cts").write_text(
        "const total: number = 2;\nmodule.exports = { total };\n", encoding="utf-8"
    )

    result = EslintRunner().run_with_status(tmp_path)

    assert result.status is ScannerState.RAN
    assert not [finding for finding in result.findings if finding.rule == "parse-error"]


def test_jsx_is_parsed_without_a_typescript_parser(monkeypatch, tmp_path):
    _require_eslint()
    monkeypatch.setattr(
        "vibecheck.runners.eslint._typescript_parser_path", lambda _binary: None
    )
    (tmp_path / "App.jsx").write_text(
        "export function App() {\n"
        '  return <button type="button">click</button>;\n'
        "}\n",
        encoding="utf-8",
    )

    result = EslintRunner().run_with_status(tmp_path)

    assert result.status is ScannerState.RAN
    assert not [finding for finding in result.findings if finding.rule == "parse-error"]


def test_mts_and_cts_are_skipped_without_a_parser(monkeypatch, tmp_path):
    _require_eslint()
    monkeypatch.setattr(
        "vibecheck.runners.eslint._typescript_parser_path", lambda _binary: None
    )
    (tmp_path / "module.mts").write_text(
        "export const count: number = 1;\n", encoding="utf-8"
    )
    (tmp_path / "legacy.cts").write_text(
        "const total: number = 2;\nmodule.exports = { total };\n", encoding="utf-8"
    )

    result = EslintRunner().run_with_status(tmp_path)

    assert result.status is ScannerState.SKIPPED
    assert "TypeScript" in result.reason
    assert "parser" in result.reason
    assert not [finding for finding in result.findings if finding.rule == "parse-error"]


def test_typescript_files_are_skipped_when_javascript_is_also_scanned(
    monkeypatch, tmp_path
):
    _require_eslint()
    monkeypatch.setattr(
        "vibecheck.runners.eslint._typescript_parser_path", lambda _binary: None
    )
    (tmp_path / "app.js").write_text(
        'export const greeting = "hello";\n', encoding="utf-8"
    )
    (tmp_path / "helper.ts").write_text(
        "export interface User { name: string }\n", encoding="utf-8"
    )

    result = EslintRunner().run_with_status(tmp_path)

    assert result.status is ScannerState.RAN
    assert "TypeScript" in result.reason
    assert "parser" in result.reason
    assert not [finding for finding in result.findings if finding.rule == "parse-error"]


def test_parser_override_env_var_is_used(monkeypatch, tmp_path):
    parser = tmp_path / "parser.mjs"
    parser.write_text("export default {};\n", encoding="utf-8")
    monkeypatch.setenv("VIBECHECK_TS_ESLINT_PARSER", str(parser))

    assert _typescript_parser_path(None) == str(parser)


def test_parser_override_may_point_at_a_parser_package_directory(
    monkeypatch, tmp_path
):
    package = tmp_path / "parser-package"
    entry = package / "dist" / "index.js"
    entry.parent.mkdir(parents=True)
    entry.write_text("export default {};\n", encoding="utf-8")
    monkeypatch.setenv("VIBECHECK_TS_ESLINT_PARSER", str(package))

    assert _typescript_parser_path(None) == str(entry)


def test_missing_parser_override_is_ignored(monkeypatch, tmp_path):
    monkeypatch.setenv(
        "VIBECHECK_TS_ESLINT_PARSER", str(tmp_path / "does-not-exist.js")
    )

    assert _typescript_parser_path(None) is None


def test_parser_is_resolved_from_a_global_eslint_install(tmp_path):
    node_modules = tmp_path / "node_modules"
    eslint_bin = node_modules / "eslint" / "bin" / "eslint.js"
    eslint_bin.parent.mkdir(parents=True)
    eslint_bin.write_text("// eslint\n", encoding="utf-8")
    parser = node_modules / "@typescript-eslint" / "parser" / "dist" / "index.js"
    parser.parent.mkdir(parents=True)
    parser.write_text("export default {};\n", encoding="utf-8")

    assert _typescript_parser_path(str(eslint_bin)) == str(parser)


def test_parser_is_resolved_from_a_node_prefix_wrapper(tmp_path):
    prefix = tmp_path / "node"
    wrapper = prefix / "bin" / "eslint"
    wrapper.parent.mkdir(parents=True)
    wrapper.write_text("#!/bin/sh\n", encoding="utf-8")
    parser = (
        prefix
        / "lib"
        / "node_modules"
        / "@typescript-eslint"
        / "parser"
        / "dist"
        / "index.js"
    )
    parser.parent.mkdir(parents=True)
    parser.write_text("export default {};\n", encoding="utf-8")

    assert _typescript_parser_path(str(wrapper)) == str(parser)


def test_service_worker_browser_node_and_es2024_globals_are_defined(tmp_path):
    _require_eslint()
    (tmp_path / "globals.js").write_text(
        "export const snapshot = {\n"
        "  intl: Intl.DateTimeFormat,\n"
        "  clone: structuredClone,\n"
        "  channel: new BroadcastChannel('updates'),\n"
        "  workerScope: self,\n"
        "  cacheStorage: caches,\n"
        "  clientList: clients,\n"
        "  activate: skipWaiting,\n"
        "  importScripts: importScripts,\n"
        "  nodeGlobal: globalThis,\n"
        "  buffer: Buffer,\n"
        "  process: process,\n"
        "  dir: __dirname,\n"
        "  storage: localStorage,\n"
        "  origin: location.origin,\n"
        "  agent: navigator.userAgent,\n"
        "  timer: setTimeout,\n"
        "  url: new URL('https://example.test'),\n"
        "  response: new Response('ok'),\n"
        "  observer: ResizeObserver,\n"
        "};\n",
        encoding="utf-8",
    )

    result = EslintRunner().run_with_status(tmp_path)

    assert result.status is ScannerState.RAN
    assert not [finding for finding in result.findings if finding.rule == "no-undef"]


def test_test_runner_globals_are_defined(tmp_path):
    _require_eslint()
    (tmp_path / "App.test.js").write_text(
        "describe('App', () => {\n"
        "  beforeEach(() => {\n"
        "    localStorage.clear();\n"
        "  });\n"
        "  afterEach(() => {\n"
        "    localStorage.clear();\n"
        "  });\n"
        "  beforeAll(() => {\n"
        "    document.title = 'App';\n"
        "  });\n"
        "  afterAll(() => {\n"
        "    document.title = '';\n"
        "  });\n"
        "  it('renders', () => {\n"
        "    expect(1).toBe(1);\n"
        "  });\n"
        "  test('uses spies', () => {\n"
        "    vi.fn();\n"
        "    jest.fn();\n"
        "  });\n"
        "});\n",
        encoding="utf-8",
    )

    result = EslintRunner().run_with_status(tmp_path)

    assert result.status is ScannerState.RAN
    assert not [finding for finding in result.findings if finding.rule == "no-undef"]
