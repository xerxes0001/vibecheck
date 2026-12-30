from __future__ import annotations

import ast
import inspect

from vibecheck.checks import (
    auth_session,
    deploy_config,
    env_files,
    placeholders,
    swallowed_errors,
    unprotected_routes,
)
from vibecheck.checks._js_lexer import LexLine as OldLexLine
from vibecheck.checks._js_lexer import Token as OldToken
from vibecheck.checks._js_lexer import iter_tokens as old_iter_tokens
from vibecheck.checks.base import parse_python as old_parse_python
from vibecheck.checks.manifest_parsers import PackageSpec as OldPackageSpec
from vibecheck.graph.extractors.js_lexer import (
    LexLine,
    Token,
    iter_tokens,
    js_property_value,
    matching_back,
    matching_index,
)
from vibecheck.graph.extractors.manifests import PackageSpec
from vibecheck.graph.extractors.python import parse_python


def test_js_lexer_reexports_preserve_object_identity() -> None:
    assert OldToken is Token
    assert OldLexLine is LexLine
    assert old_iter_tokens is iter_tokens


def test_matching_index_and_back_find_balanced_delimiters() -> None:
    tokens = list(iter_tokens('fetch("/api/x", {timeout: 5})'))

    start = next(index for index, token in enumerate(tokens) if token.value == "(")
    end = matching_index(tokens, start, "(", ")")

    assert end == len(tokens) - 1
    assert matching_back(tokens, end, "(", ")") == start
    assert matching_index(tokens, start + 1, "(", ")") is None


def test_matching_index_handles_nesting() -> None:
    tokens = list(iter_tokens("f(g(h()), 1)"))

    start = next(index for index, token in enumerate(tokens) if token.value == "(")
    end = matching_index(tokens, start, "(", ")")

    assert end == len(tokens) - 1
    assert matching_back(tokens, end, "(", ")") == start


def test_js_property_value_reads_identifier_and_string_keys() -> None:
    tokens = list(iter_tokens('{httpOnly: true, "sameSite": "strict"}'))

    key, value = js_property_value(tokens, 1)
    assert (key, value.value if value else None) == ("httponly", "true")

    assert (js_property_value(tokens, 5)[0]) == "samesite"


def test_python_parser_reexport_preserves_object_identity() -> None:
    assert old_parse_python is parse_python
    assert OldPackageSpec is PackageSpec


def test_checks_no_longer_define_private_delimiter_matchers() -> None:
    assert not hasattr(auth_session, "_matching")
    assert not hasattr(auth_session, "_js_property_value")
    assert not hasattr(unprotected_routes, "_matching_index")
    assert not hasattr(unprotected_routes, "_matching_back")
    assert not hasattr(deploy_config, "_matching")
    assert not hasattr(placeholders, "_dotted_name")
    assert not hasattr(swallowed_errors, "_dotted_name")
    assert not hasattr(env_files, "_dotted_name")


def test_public_graph_api_exports_the_frozen_surface() -> None:
    from vibecheck import graph

    expected = {
        "ClusterSummary",
        "EdgeKind",
        "GraphEdge",
        "GraphMetrics",
        "GraphNode",
        "Layer",
        "LensScorecard",
        "NodeKind",
        "ReadingStep",
        "RepoGraph",
        "RequestFlow",
        "apply_findings",
        "build_graph",
        "cluster_graph",
        "compute_analytics",
        "repo_graph_from_dict",
        "repo_graph_to_dict",
        "repo_graph_to_json",
        "trace_flow",
    }
    assert expected <= set(graph.__all__)
    assert all(hasattr(graph, name) for name in expected)
    assert list(graph.__all__) == sorted(
        graph.__all__,
        key=lambda name: (not name.isupper(), name),
    )


def test_graph_modules_do_not_import_upper_layers() -> None:
    from vibecheck.graph import analytics, builder, clustering, overlay

    forbidden = (
        "vibecheck.checks",
        "vibecheck.lenses",
        "vibecheck.report",
        "vibecheck.export",
        "vibecheck.engine",
        "vibecheck.cli",
    )
    for module in (analytics, builder, clustering, overlay):
        tree = ast.parse(inspect.getsource(module))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
        assert not any(
            name.startswith(prefix)
            for name in imported
            for prefix in forbidden
        ), f"{module.__name__} imports an upper-layer module"
