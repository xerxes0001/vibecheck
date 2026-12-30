"""v2.1 adversarial Mermaid injection and sanitization tests."""

from __future__ import annotations

import re

from vibecheck.export.mermaid import (
    MERMAID_MAX_NODES,
    sanitize_mermaid_label,
    to_mermaid,
)
from vibecheck.graph.models import (
    EdgeKind,
    GraphEdge,
    GraphNode,
    Layer,
    NodeKind,
    RepoGraph,
)
from vibecheck.models import Confidence

_NODE_LINE = re.compile(r'^\s{2}(n\d{3})\["([^"\n]*)"\]$')
_EDGE_LINE = re.compile(r'^(n\d{3}) -->(?:\|"([^"\n|]*)"\|)? (n\d{3})$')
_ALLOWED_PREFIXES = (
    "flowchart LR",
    "%% ",
    "subgraph ",
    "end",
    "class ",
    "classDef ",
)


def _poisoned_graph(payloads: dict[str, str]) -> RepoGraph:
    labels = (
        payloads["mermaid_click"],
        payloads["mermaid_escape"],
        payloads["mermaid_style"],
        payloads["mermaid_brackets"],
        payloads["prompt_injection"],
        payloads["line_separator"],
        payloads["secret"],
        payloads["script"],
    )
    nodes = tuple(
        GraphNode(
            id=f"file:src/item_{index}.ts",
            kind=NodeKind.SERVICE_MODULE,
            layer=Layer.LOGIC,
            label=label,
            file=payloads["file_img"] if index == 0 else f"src/item_{index}.ts",
            role_summary=payloads["script"],
        )
        for index, label in enumerate(labels)
    )
    edges = tuple(
        GraphEdge(
            id=f"e:{nodes[index].id}|imports|{nodes[(index + 1) % len(nodes)].id}",
            source=nodes[index].id,
            target=nodes[(index + 1) % len(nodes)].id,
            kind=EdgeKind.IMPORTS,
            confidence=Confidence.HIGH,
            label=labels[(index + 2) % len(labels)],
            file="src/item_0.ts",
        )
        for index in range(len(nodes))
    )
    return RepoGraph(
        generated_at="2026-12-27T00:00:00Z",
        target=".",
        nodes=nodes,
        edges=edges,
    )


def test_hostile_repo_mermaid_is_sanitized(hostile_v21) -> None:
    payloads = hostile_v21.payloads
    mermaid = to_mermaid(hostile_v21.graph)
    lowered = mermaid.lower()

    assert "click " not in lowered
    assert "javascript:" not in lowered
    assert "vbscript:" not in lowered
    assert "href" not in lowered
    assert "style " not in lowered
    assert payloads["script"] not in mermaid
    assert payloads["secret"] not in mermaid
    assert "/root/" not in mermaid
    assert "/tmp/" not in mermaid
    for line in mermaid.splitlines():
        assert not line.lstrip().startswith(("click", "style "))
        if line.lstrip().startswith("n") and "[" in line:
            match = _NODE_LINE.match(line)
            assert match is not None, line


def test_mermaid_neutralizes_directive_and_bracket_payloads(v21_payloads) -> None:
    mermaid = to_mermaid(_poisoned_graph(v21_payloads))
    lowered = mermaid.lower()

    assert "click" not in lowered
    assert "javascript" not in lowered
    assert "vbscript" not in lowered
    assert "href" not in lowered
    assert "<!--" not in mermaid
    assert "</script" not in lowered
    assert "\u2028" not in mermaid
    assert "\u2029" not in mermaid
    assert v21_payloads["secret"] not in mermaid
    assert not any(line.lstrip().startswith(("click", "style ")) for line in mermaid.splitlines())
    assert "&lt;script&gt;" in mermaid


def test_mermaid_node_and_edge_lines_follow_the_strict_grammar(v21_payloads) -> None:
    mermaid = to_mermaid(_poisoned_graph(v21_payloads))
    node_ids: list[str] = []
    for line in mermaid.splitlines():
        stripped = line.strip()
        if _NODE_LINE.match(line):
            match = _NODE_LINE.match(line)
            assert match is not None
            node_ids.append(match.group(1))
            label = match.group(2)
            assert not any(char in label for char in '[]|"')
            assert "-->" not in label
            continue
        if _EDGE_LINE.match(stripped):
            match = _EDGE_LINE.match(stripped)
            assert match is not None
            if match.group(2) is not None:
                label = match.group(2)
                assert not any(char in label for char in '[]|"')
            continue
        assert stripped == "end" or stripped.startswith(_ALLOWED_PREFIXES), stripped
    assert node_ids == sorted(node_ids)
    assert len(node_ids) == 8


def test_mermaid_sequential_ids_and_caps(hostile_v21) -> None:
    mermaid = to_mermaid(hostile_v21.graph)
    node_ids = [
        match.group(1)
        for line in mermaid.splitlines()
        if (match := _NODE_LINE.match(line)) is not None
    ]
    assert node_ids == [f"n{index:03d}" for index in range(1, len(node_ids) + 1)]
    assert len(node_ids) <= MERMAID_MAX_NODES
    assert hostiles_are_absent(mermaid, hostile_v21.payloads)


def hostiles_are_absent(mermaid: str, payloads: dict[str, str]) -> bool:
    lowered = mermaid.lower()
    return (
        "javascript:" not in lowered
        and "click " not in lowered
        and "href" not in lowered
        and payloads["secret"] not in mermaid
        and "</script" not in lowered
    )


def test_sanitize_mermaid_label_strips_controls_and_directives() -> None:
    raw = '"] --> x; click n1 "javascript:alert(1)"\nnext\u2028line'
    cleaned = sanitize_mermaid_label(raw)
    lowered = cleaned.lower()
    assert "click" not in lowered
    assert "javascript:" not in lowered
    assert "-->" not in cleaned
    assert "\n" not in cleaned
    assert "\u2028" not in cleaned
    assert '"' not in cleaned
    assert "[" not in cleaned and "]" not in cleaned
    assert len(sanitize_mermaid_label("x" * 200)) <= 48
