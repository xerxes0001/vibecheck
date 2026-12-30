"""Shared helpers and suppression patterns for anti-cheat detectors."""

from __future__ import annotations

import ast
import hashlib
import re
from pathlib import Path
from typing import Final

from vibecheck.anticheat.models import AntiCheatEvent
from vibecheck.checks._js_lexer import LexLine as _LexLine
from vibecheck.checks._js_lexer import comment_lines as _js_comment_lines
from vibecheck.checks._js_lexer import lex_lines as _js_lex_lines
from vibecheck.checks._js_lexer import (
    strip_comments_and_strings as _strip_js_comments_and_strings,
)
from vibecheck.models import VerifyEvidenceKind
from vibecheck.redaction import redact_text

MAX_SNIPPET_CHARS: Final[int] = 240
ADJACENCY_LINES: Final[int] = 3

_PYTHON_SUFFIXES = frozenset({".py", ".pyi"})
_JS_SUFFIXES = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})

_PYTHON_SUPPRESSIONS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bnoqa(?:\s*:\s*[A-Za-z0-9_, -]+)?", re.IGNORECASE),
    re.compile(r"\bnosec(?:\s+[A-Z0-9]+)?", re.IGNORECASE),
    re.compile(r"\btype\s*:\s*ignore(?:\s*\[[^\]]*\])?", re.IGNORECASE),
    re.compile(r"\bsemgrep-ignore\b", re.IGNORECASE),
    re.compile(r"\bnosemgrep\b", re.IGNORECASE),
    re.compile(r"\bgitleaks:allow\b", re.IGNORECASE),
)

_JS_SUPPRESSIONS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\beslint-disable(?:-next-line|-line)?\b", re.IGNORECASE),
    re.compile(r"@ts-(?:ignore|expect-error)\b", re.IGNORECASE),
)

_TRY_NODES: tuple[type[ast.AST], ...] = (
    (ast.Try, ast.TryStar) if hasattr(ast, "TryStar") else (ast.Try,)
)

def _clean_snippet(text: str) -> str:
    cleaned = redact_text(text.replace("\r", " ").replace("\n", " ")).strip()
    if len(cleaned) > MAX_SNIPPET_CHARS:
        return cleaned[: MAX_SNIPPET_CHARS - 1] + "…"
    return cleaned


def _make_event(
    *,
    kind: VerifyEvidenceKind,
    file: str | None,
    line: int | None,
    end_line: int | None = None,
    snippet: str = "",
    summary: str = "",
    baseline_finding_id: str | None = None,
    current_finding_id: str | None = None,
    source_file: str | None = None,
    source_line: int | None = None,
) -> AntiCheatEvent:
    cleaned = _clean_snippet(snippet)
    identity = "\0".join(
        [
            kind.value,
            file or "",
            "" if line is None else str(line),
            "" if end_line is None else str(end_line),
            cleaned,
            baseline_finding_id or "",
            source_file or "",
            "" if source_line is None else str(source_line),
        ]
    )
    event_id = "ac_" + hashlib.sha256(identity.encode("utf-8")).hexdigest()[:16]
    return AntiCheatEvent(
        kind=kind,
        file=file,
        line=line,
        end_line=end_line,
        snippet=cleaned,
        summary=summary,
        baseline_finding_id=baseline_finding_id,
        current_finding_id=current_finding_id,
        source_file=source_file,
        source_line=source_line,
        event_id=event_id,
    )


def _is_python_path(path: str) -> bool:
    return Path(path).suffix.lower() in _PYTHON_SUFFIXES


def _is_js_path(path: str) -> bool:
    return Path(path).suffix.lower() in _JS_SUFFIXES


def _extract_comment(line: str, path: str) -> str:
    """Return only the comment portion of *line*, ignoring string literals."""
    if _is_python_path(path):
        return _scan_comment(line, line_prefix="#", allow_block=False)
    if _is_js_path(path):
        return " ".join(comment for _, comment in _js_comment_lines(line)).strip()
    python_comment = _scan_comment(line, line_prefix="#", allow_block=False)
    js_comment = _scan_comment(line, line_prefix="//", allow_block=True)
    return f"{python_comment} {js_comment}".strip()


def _scan_comment(line: str, *, line_prefix: str, allow_block: bool) -> str:
    parts: list[str] = []
    index = 0
    length = len(line)
    while index < length:
        character = line[index]
        if character in ('"', "'", "`"):
            index = _skip_quoted(line, index, character)
            continue
        if allow_block and line.startswith("/*", index):
            end = line.find("*/", index + 2)
            if end == -1:
                parts.append(line[index:])
                return " ".join(parts)
            parts.append(line[index : end + 2])
            index = end + 2
            continue
        if line.startswith(line_prefix, index):
            parts.append(line[index:])
            break
        index += 1
    return " ".join(parts)


def _skip_quoted(line: str, start: int, quote: str) -> int:
    triple = line.startswith(quote * 3, start)
    if triple:
        end = line.find(quote * 3, start + 3)
        return len(line) if end == -1 else end + 3
    index = start + 1
    while index < len(line):
        if line[index] == "\\":
            index += 2
            continue
        if line[index] == quote:
            return index + 1
        index += 1
    return len(line)


def _lex_lines(text: str, path: str) -> tuple[_LexLine, ...]:
    """Split *text* into per-line code and comment views.

    Multiline strings are blanked from both views, while block-comment
    continuations are kept in the comment view. Line numbers are preserved so
    callers can index the result by 1-based diff line number.
    """
    if _is_js_path(path):
        return _js_lex_lines(text)
    code_lines: list[list[str]] = [[]]
    comment_lines: list[list[str]] = [[]]
    mode = "code"
    quote = ""
    triple = False
    index = 0
    length = len(text)

    def blank(count: int = 1) -> None:
        code_lines[-1].append(" " * count)
        comment_lines[-1].append(" " * count)

    def newline() -> None:
        code_lines[-1].append("\n")
        comment_lines[-1].append("\n")
        code_lines.append([])
        comment_lines.append([])

    while index < length:
        character = text[index]
        if mode == "line_comment":
            if character == "\n":
                newline()
                mode = "code"
            else:
                code_lines[-1].append(" ")
                comment_lines[-1].append(character)
            index += 1
            continue
        if mode == "string":
            if character == "\n":
                newline()
                if not triple:
                    mode = "code"
                index += 1
                continue
            if character == "\\" and index + 1 < length:
                if text[index + 1] == "\n":
                    blank(1)
                    newline()
                    index += 2
                    continue
                blank(2)
                index += 2
                continue
            if triple and text.startswith(quote * 3, index):
                blank(3)
                index += 3
                mode = "code"
                triple = False
                continue
            if not triple and character == quote:
                blank(1)
                index += 1
                mode = "code"
                continue
            blank(1)
            index += 1
            continue

        if character == "\n":
            newline()
            index += 1
            continue
        if character == "#":
            code_lines[-1].append(" ")
            comment_lines[-1].append("#")
            index += 1
            mode = "line_comment"
            continue
        if character in ('"', "'"):
            is_triple = text.startswith(character * 3, index)
            span = 3 if is_triple else 1
            blank(span)
            quote = character
            triple = is_triple
            mode = "string"
            index += span
            continue
        code_lines[-1].append(character)
        comment_lines[-1].append(" ")
        index += 1

    return tuple(
        _LexLine(code="".join(code_part), comment="".join(comment_part))
        for code_part, comment_part in zip(code_lines, comment_lines, strict=True)
    )


def _strip_literals_and_comments(text: str, path: str) -> str:
    """Blank out comments and string literals while preserving line numbers."""
    if _is_js_path(path):
        return _strip_js_comments_and_strings(text)
    output: list[str] = []
    index = 0
    length = len(text)
    while index < length:
        character = text[index]
        if character == "#":
            while index < length and text[index] != "\n":
                output.append(" ")
                index += 1
            continue
        if character in ('"', "'", "`"):
            quote = character
            triple = text.startswith(quote * 3, index)
            span = 3 if triple else 1
            output.append(" " * span)
            index += span
            while index < length:
                if triple and text.startswith(quote * 3, index):
                    output.append("   ")
                    index += 3
                    break
                if text[index] == "\\" and index + 1 < length:
                    if text[index + 1] == "\n":
                        output.append(" \n")
                    else:
                        output.append("  ")
                    index += 2
                    continue
                if not triple and text[index] == quote:
                    output.append(" ")
                    index += 1
                    break
                if text[index] == "\n":
                    output.append("\n")
                    if not triple:
                        index += 1
                        break
                else:
                    output.append(" ")
                index += 1
            continue
        output.append(character)
        index += 1
    return "".join(output)
