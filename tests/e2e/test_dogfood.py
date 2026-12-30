"""Dogfood release gate (Task 40)."""

from __future__ import annotations

import ast
import io
import json
import re
import tokenize
from pathlib import Path

import pytest


def _pass_only_functions(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    offenders: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        body = [
            statement
            for statement in node.body
            if not (
                isinstance(statement, ast.Expr)
                and isinstance(statement.value, ast.Constant)
                and isinstance(statement.value.value, str)
            )
        ]
        if len(body) == 1 and isinstance(body[0], ast.Pass):
            offenders.append(f"{path}:{node.lineno}:{node.name}")
        if (
            len(body) == 1
            and isinstance(body[0], ast.Raise)
            and "NotImplementedError" in ast.unparse(body[0])
        ):
            offenders.append(f"{path}:{node.lineno}:{node.name}")
    return offenders


def _todo_comments(path: Path) -> list[str]:
    offenders: list[str] = []
    source = path.read_text(encoding="utf-8")
    try:
        tokens = tokenize.generate_tokens(io.StringIO(source).readline)
    except tokenize.TokenError:
        return offenders
    for token in tokens:
        if token.type == tokenize.COMMENT and re.search(
            r"\b(TODO|FIXME|XXX)\b", token.string
        ):
            offenders.append(f"{path}:{token.start[0]}:{token.string.strip()}")
    return offenders


def _production_files(repo_root: Path) -> list[Path]:
    return sorted((repo_root / "src" / "vibecheck").rglob("*.py"))


def test_repository_dogfood_scan_is_clean(
    run_cli, repo_root, tmp_path
):
    json_path = tmp_path / "dogfood.json"
    sarif_path = tmp_path / "dogfood.sarif"
    html_path = tmp_path / "dogfood.html"

    result = run_cli(
        "scan",
        repo_root,
        "--offline",
        "--no-cache",
        "--fail-on",
        "none",
        "--json",
        json_path,
        "--sarif",
        sarif_path,
        "--out",
        html_path,
        cwd=repo_root,
    )
    assert result.returncode == 0, result.stderr

    report = json.loads(json_path.read_text(encoding="utf-8"))
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    html = html_path.read_text(encoding="utf-8")

    jsonschema = pytest.importorskip("jsonschema")
    schema_path = repo_root / "src" / "vibecheck" / "schemas" / "scan-report.schema.json"
    jsonschema.Draft202012Validator(
        json.loads(schema_path.read_text(encoding="utf-8"))
    ).validate(report)

    assert report["schema_version"] == "2.0"
    assert report["summary"]["fix_now"] == 0
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "vibecheck"
    assert html.lstrip().startswith("<!DOCTYPE html>")

    combined = "\n".join(
        [
            json_path.read_text(encoding="utf-8"),
            sarif_path.read_text(encoding="utf-8"),
            html,
        ]
    )
    assert not re.search(r"AKIA[0-9A-Z]{16}", combined)
    assert "BEGIN PRIVATE KEY" not in combined
    assert not re.search(r"\bsk_(?:live|test)_[A-Za-z0-9]{12,}", combined)

    assert not list(repo_root.rglob("vibecheck-report.html"))
    assert not (repo_root / "dogfood.json").exists()
    assert not (repo_root / "vibecheck-self.json").exists()
    assert not (repo_root / ".vibecheck-cache").exists()


def test_production_code_has_no_stub_markers(repo_root):
    offenders: list[str] = []
    for path in _production_files(repo_root):
        offenders.extend(_pass_only_functions(path))
        offenders.extend(_todo_comments(path))

    assert offenders == []


def test_doctor_reports_builtin_fallbacks(run_cli):
    result = run_cli("doctor", "--json")

    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["schema_version"] == "2.0"
    assert payload["builtin_coverage"]
    assert all(
        item["fallback_rule_ids"]
        for item in payload["scanners"]
        if not item["installed"]
    )
