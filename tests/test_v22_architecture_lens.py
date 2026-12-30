"""Wave 1 tests for the architecture lens runtime candidate policy."""

from __future__ import annotations

from pathlib import Path

from vibecheck.filesystem import FileIndex, SourceFile
from vibecheck.graph.models import GraphNode, Layer, NodeKind, RepoGraph
from vibecheck.lenses.architecture import evaluate


def _node(file: str, *, exports: tuple[str, ...] = ()) -> GraphNode:
    return GraphNode(
        id=f"file:{file}",
        kind=NodeKind.SERVICE_MODULE,
        layer=Layer.LOGIC,
        label=file,
        file=file,
        exports=exports,
    )


def _files(contents: dict[str, str]) -> FileIndex:
    return FileIndex(
        root=Path("/repo"),
        files=tuple(
            SourceFile(
                path=Path("/repo") / file,
                relative=file,
                size=len(text.encode()),
                sha256="",
                text=text,
            )
            for file, text in contents.items()
        ),
    )


def test_god_module_ignores_generated_html_and_bundled_mjs() -> None:
    files = _files(
        {
            "docs/demo/messy-app-map.html": "line\n" * 500,
            "src/vibecheck/rules/eslint.config.mjs": "export const x = 1;\n" * 500,
            "src/app.py": "x = 1\n" * 500,
        }
    )
    graph = RepoGraph(
        nodes=(
            _node("docs/demo/messy-app-map.html"),
            _node("src/vibecheck/rules/eslint.config.mjs"),
            _node("src/app.py"),
        )
    )

    findings = evaluate(graph, files=files)

    assert [
        finding.file
        for finding in findings
        if finding.canonical_rule_id.endswith(".god-module")
    ] == ["src/app.py"]


def test_god_module_thresholds_still_apply_to_runtime_modules() -> None:
    files = _files({"src/oauth.ts": "const value = 1;\n" * 401})
    graph = RepoGraph(nodes=(_node("src/oauth.ts"),))

    findings = evaluate(graph, files=files)

    assert any(
        finding.canonical_rule_id.endswith(".god-module")
        and finding.file == "src/oauth.ts"
        for finding in findings
    )
