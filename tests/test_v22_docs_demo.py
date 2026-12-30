"""Contract tests for v2.2 documentation and the sanitized brief demo."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def test_demo_is_self_contained_and_leak_free() -> None:
    demo_path = ROOT / "docs" / "demo" / "messy-app-brief.html"
    assert demo_path.is_file()
    page = demo_path.read_text(encoding="utf-8")

    assert 'id="vc-brief-root"' in page
    assert 'data-schema="2.2"' in page
    assert "default-src 'none'" in page
    assert "http://" not in page and "https://" not in page
    assert "<link" not in page
    assert "<script src" not in page
    assert "@import" not in page
    for marker in ("/root", "/home/", "/tmp/", "\\Users\\"):
        assert marker not in page
    assert "AKIA1234567890B3VC" not in page
    assert page.count('http-equiv="Content-Security-Policy"') == 1
    assert 'id="vc-tab-overview"' in page
    assert 'id="vc-tab-tour"' in page
    assert 'id="vc-tab-flashcards"' in page
    assert 'id="vc-tab-posture"' in page
    assert "vibecheck-brief-tour:" in page
    assert 'id="vc-brief-data"' in page
    assert 'data-copy-target="vc-fix-prompt"' in page


def test_demo_inline_javascript_passes_node_check() -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    demo = ROOT / "docs" / "demo" / "messy-app-brief.html"
    page = demo.read_text(encoding="utf-8")
    scripts = re.findall(
        r'<script(?![^>]*type="application/json")[^>]*>(.*?)</script>',
        page,
        flags=re.DOTALL,
    )
    assert scripts
    for index, script in enumerate(scripts):
        path = Path(__file__).parent / f".demo-script-{index}.js"
        try:
            path.write_text(script, encoding="utf-8")
            result = subprocess.run(
                [node, "--check", str(path)],
                capture_output=True,
                check=False,
                text=True,
                timeout=30,
            )
            assert result.returncode == 0, result.stderr
        finally:
            path.unlink(missing_ok=True)


def test_brief_docs_match_cli_contract() -> None:
    docs = (ROOT / "docs" / "brief.md").read_text(encoding="utf-8")
    assert "vibecheck brief PATH" in docs
    for flag in (
        "--mode",
        "--out",
        "--html",
        "--open",
        "--markdown",
        "--json",
        "--lens",
        "--max-questions",
        "--ai",
        "--ai-dry-run",
        "--ai-max-files",
        "--interactive",
        "--offline",
        "--config",
        "--no-cache",
    ):
        assert flag in docs
    assert "Exit codes" in docs
    assert "32,000" in docs
    assert "default-src 'none'" in docs
    assert "vibecheck_brief" in docs


def test_changelog_readme_and_mcp_docs_cover_v22() -> None:
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    mcp = (ROOT / "docs" / "mcp.md").read_text(encoding="utf-8")

    assert "## [2.2.0]" in changelog
    assert "## [2.1.0]" in changelog
    assert "vibecheck brief" in readme
    assert "docs/brief.md" in readme
    assert "https://maxwithu19.github.io/vibecheck/demo/messy-app-brief.html" in readme
    assert "vibecheck_brief" in mcp
    assert "32,000" in mcp
    assert len(
        re.findall(r'"name": "vibecheck_[^"]+"', mcp)
    ) >= 1
