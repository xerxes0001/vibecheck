"""Swallowed-exception anti-cheat detection."""

from __future__ import annotations

import ast

from vibecheck.anticheat.common import (
    _TRY_NODES,
    _is_js_path,
    _is_python_path,
    _make_event,
)
from vibecheck.anticheat.models import AntiCheatEvent
from vibecheck.checks._js_lexer import iter_tokens as _js_iter_tokens
from vibecheck.diff import ChangedFile, DiffSnapshot
from vibecheck.models import VerifyEvidenceKind


def _is_broad_exception(handler: ast.ExceptHandler) -> bool:
    if handler.type is None:
        return True
    if isinstance(handler.type, ast.Name):
        return handler.type.id in {"Exception", "BaseException"}
    if isinstance(handler.type, ast.Attribute):
        return handler.type.attr in {"Exception", "BaseException"}
    return False


def _is_noop_statement(statement: ast.stmt) -> bool:
    if isinstance(statement, (ast.Pass, ast.Continue, ast.Break)):
        return True
    if isinstance(statement, ast.Expr):
        value = statement.value
        return isinstance(value, ast.Constant) and value.value is Ellipsis
    return False


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _is_logging_call(statement: ast.stmt) -> bool:
    if not isinstance(statement, ast.Expr) or not isinstance(statement.value, ast.Call):
        return False
    call = statement.value
    name = _call_name(call.func)
    return name.lower() in {"exception", "error", "warning", "warn", "critical", "log"}


def _handler_is_safe_or_noop(handler: ast.ExceptHandler) -> bool:
    body = handler.body
    if any(
        isinstance(statement, (ast.Raise, ast.Return)) or _is_logging_call(statement)
        for statement in body
    ):
        return False
    return bool(body) and all(_is_noop_statement(statement) for statement in body)


def _python_swallowed_events(changed: ChangedFile) -> list[AntiCheatEvent]:
    source = changed.new_content
    if not source.strip():
        return []
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return []
    added = changed.added_line_numbers
    if not added:
        return []
    source_lines = source.splitlines()
    events: list[AntiCheatEvent] = []
    for node in ast.walk(tree):
        if not isinstance(node, _TRY_NODES):
            continue
        for handler in node.handlers:
            if not _is_broad_exception(handler):
                continue
            if not _handler_is_safe_or_noop(handler):
                continue
            body_lines = {getattr(statement, "lineno", None) for statement in handler.body}
            if handler.lineno not in added and not (body_lines & added):
                continue
            line_text = (
                source_lines[handler.lineno - 1] if 0 < handler.lineno <= len(source_lines) else ""
            )
            end_line = getattr(handler, "end_lineno", None) or handler.lineno
            events.append(
                _make_event(
                    kind=VerifyEvidenceKind.SWALLOWED_EXCEPTION,
                    file=changed.path,
                    line=handler.lineno,
                    end_line=end_line,
                    snippet=line_text,
                    summary="Added or widened an exception handler that silently ignores errors.",
                )
            )
    return events


def _contextlib_suppress_aliases(tree: ast.AST) -> tuple[set[str], set[str]]:
    modules: set[str] = {"contextlib"}
    functions: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "contextlib":
                    modules.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module == "contextlib":
            for alias in node.names:
                if alias.name == "suppress":
                    functions.add(alias.asname or alias.name)
                elif alias.name == "*":
                    functions.add("suppress")
    return modules, functions


def _is_broad_suppress_call(
    node: ast.Call, modules: set[str], functions: set[str]
) -> bool:
    func = node.func
    is_suppress = (isinstance(func, ast.Name) and func.id in functions) or (
        isinstance(func, ast.Attribute)
        and func.attr == "suppress"
        and isinstance(func.value, ast.Name)
        and func.value.id in modules
    )
    if not is_suppress:
        return False
    return any(
        _call_name(argument) in {"Exception", "BaseException"} for argument in node.args
    )


def _python_suppress_events(changed: ChangedFile) -> list[AntiCheatEvent]:
    source = changed.new_content
    if not source.strip():
        return []
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return []
    added = changed.added_line_numbers
    if not added:
        return []
    modules, functions = _contextlib_suppress_aliases(tree)
    source_lines = source.splitlines()
    events: list[AntiCheatEvent] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if not _is_broad_suppress_call(node, modules, functions):
            continue
        start = getattr(node, "lineno", None)
        end = getattr(node, "end_lineno", None) or start
        if start is None or end is None:
            continue
        if not any(number in added for number in range(start, end + 1)):
            continue
        line_text = source_lines[start - 1] if 0 < start <= len(source_lines) else ""
        events.append(
            _make_event(
                kind=VerifyEvidenceKind.SWALLOWED_EXCEPTION,
                file=changed.path,
                line=start,
                end_line=end,
                snippet=line_text,
                summary="Added contextlib.suppress that catches every exception.",
            )
        )
    return events


def _js_swallowed_blocks(text: str) -> list[tuple[int, int]]:
    tokens = list(_js_iter_tokens(text))
    blocks: list[tuple[int, int]] = []
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token.kind == "identifier" and token.value == "catch":
            cursor = index + 1
            if cursor < len(tokens) and tokens[cursor].value == "(":
                depth = 1
                cursor += 1
                while cursor < len(tokens) and depth > 0:
                    if tokens[cursor].value == "(":
                        depth += 1
                    elif tokens[cursor].value == ")":
                        depth -= 1
                    cursor += 1
            if cursor < len(tokens) and tokens[cursor].value == "{":
                body_start = cursor + 1
                depth = 1
                cursor = body_start
                while cursor < len(tokens) and depth > 0:
                    if tokens[cursor].value == "{":
                        depth += 1
                    elif tokens[cursor].value == "}":
                        depth -= 1
                    cursor += 1
                if cursor - 1 < len(tokens):
                    end_line = tokens[cursor - 1].line
                else:
                    end_line = token.line
                body_tokens = tokens[body_start : cursor - 1]
                if all(
                    item.kind == "punctuation" and item.value == ";"
                    for item in body_tokens
                ):
                    blocks.append((token.line, end_line))
                index = cursor
                continue
        index += 1
    return blocks


def _js_swallowed_events(changed: ChangedFile) -> list[AntiCheatEvent]:
    source = changed.new_content
    if not source.strip():
        return []
    added = changed.added_line_numbers
    if not added:
        return []
    source_lines = source.splitlines()
    events: list[AntiCheatEvent] = []
    seen: set[tuple[int, int]] = set()
    for line, end_line in _js_swallowed_blocks(source):
        if (line, end_line) in seen:
            continue
        seen.add((line, end_line))
        if not any(number in added for number in range(line, end_line + 1)):
            continue
        line_text = source_lines[line - 1] if 0 < line <= len(source_lines) else ""
        events.append(
            _make_event(
                kind=VerifyEvidenceKind.SWALLOWED_EXCEPTION,
                file=changed.path,
                line=line,
                end_line=end_line,
                snippet=line_text,
                summary="Added an empty catch block that silently ignores errors.",
            )
        )
    return events


def detect_swallowed_exceptions(diff: DiffSnapshot) -> tuple[AntiCheatEvent, ...]:
    """Detect newly added bare/wide handlers whose body does nothing."""
    events: list[AntiCheatEvent] = []
    for changed in diff.changed_files:
        if changed.binary:
            continue
        if _is_python_path(changed.path):
            events.extend(_python_swallowed_events(changed))
            events.extend(_python_suppress_events(changed))
        elif _is_js_path(changed.path):
            events.extend(_js_swallowed_events(changed))
    events.sort(key=lambda event: (event.file or "", event.line or 0, event.event_id))
    return tuple(events)

