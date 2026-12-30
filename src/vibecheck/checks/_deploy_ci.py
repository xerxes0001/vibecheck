"""Taint and sink analysis helpers for deploy checks."""

from __future__ import annotations

import ast

from vibecheck.checks._deploy_hosting import (
    _REQUEST_SOURCE,
    _SQL_KEYWORD,
)
from vibecheck.graph.extractors._python_bridge import dotted_name


def _is_request_source(node: ast.AST) -> bool:
    dotted = dotted_name(node)
    return any(
        dotted == prefix or dotted.startswith(f"{prefix}.")
        for prefix in _REQUEST_SOURCE
    )


def _names_in(node: ast.AST) -> set[str]:
    names: set[str] = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Name):
            names.add(child.id)
    return names


def _taints(expr: ast.AST, tainted: set[str]) -> bool:
    return _is_request_source(expr) or bool(_names_in(expr) & tainted)


def _contains_request(expr: ast.AST) -> bool:
    return any(_is_request_source(child) for child in ast.walk(expr))


def _is_sql_construction(expr: ast.AST, tainted: set[str]) -> bool:
    if not _taints(expr, tainted):
        return False
    text = ast.unparse(expr) if hasattr(ast, "unparse") else ""
    return bool(_SQL_KEYWORD.search(text))


def _taint_state(function: ast.AST) -> tuple[set[str], set[str]]:
    tainted: set[str] = set()
    sql_tainted: set[str] = set()
    changed = True
    while changed:
        changed = False
        for node in ast.walk(function):
            if not isinstance(node, (ast.Assign, ast.AnnAssign)):
                continue
            value = node.value
            if value is None:
                continue
            targets = (
                node.targets if isinstance(node, ast.Assign) else [node.target]
            )
            target_names = {
                target.id for target in targets if isinstance(target, ast.Name)
            }
            if _taints(value, tainted):
                before = len(tainted)
                tainted.update(target_names)
                changed = changed or len(tainted) > before
            if _is_sql_construction(value, tainted):
                before_sql = len(sql_tainted)
                sql_tainted.update(target_names)
                changed = changed or len(sql_tainted) > before_sql
    return tainted, sql_tainted


def _has_path_containment(function: ast.AST) -> bool:
    names = {
        dotted_name(node.func).lower()
        for node in ast.walk(function)
        if isinstance(node, ast.Call)
    }
    return any(
        name.endswith(("is_relative_to", "commonpath"))
        for name in names
    )


def _is_shell_true(call: ast.Call) -> bool:
    for keyword in call.keywords:
        if (
            keyword.arg == "shell"
            and isinstance(keyword.value, ast.Constant)
            and keyword.value.value is True
        ):
            return True
    return False


def _is_shell_call(call: ast.Call, tainted: set[str]) -> bool:
    name = dotted_name(call.func).lower()
    shell_inherent = name in {"os.system", "os.popen"} or name.endswith(
        (".os.system", ".os.popen")
    )
    if shell_inherent:
        return any(_taints(argument, tainted) for argument in call.args)
    if not _is_shell_true(call):
        return False
    return any(_taints(argument, tainted) for argument in call.args) or any(
        _taints(keyword.value, tainted) for keyword in call.keywords
    )


def _is_sql_sink(call: ast.Call, tainted: set[str], sql_tainted: set[str]) -> bool:
    name = dotted_name(call.func).lower()
    if name.rsplit(".", 1)[-1] not in {
        "execute",
        "executemany",
        "executescript",
        "query",
        "raw",
    }:
        return False
    if not call.args:
        return False
    query = call.args[0]
    if isinstance(query, ast.Name) and query.id in sql_tainted:
        return True
    return _is_sql_construction(query, tainted) or _contains_request(query)

