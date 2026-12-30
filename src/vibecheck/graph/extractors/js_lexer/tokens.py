"""Tokenization for JavaScript and TypeScript source text."""

from __future__ import annotations

from collections.abc import Iterator

from vibecheck.graph.extractors.js_lexer.models import Token

_MULTI_CHARACTER_OPERATORS = (
    "===",
    "!==",
    ">=",
    "<=",
    "==",
    "!=",
    "=>",
    "&&",
    "||",
    "??",
    "?.",
)

def iter_tokens(text: str, *, max_tokens: int = 200_000) -> Iterator[Token]:
    """Yield bounded JS/TS tokens while skipping comments and preserving offsets."""
    index = 0
    line = 1
    length = len(text)
    produced = 0
    while index < length and produced < max_tokens:
        char = text[index]
        if char in " \t\r":
            index += 1
            continue
        if char == "\n":
            line += 1
            index += 1
            continue
        if char == "/" and index + 1 < length and text[index + 1] == "/":
            index += 2
            while index < length and text[index] not in "\r\n":
                index += 1
            continue
        if char == "/" and index + 1 < length and text[index + 1] == "*":
            index += 2
            while index + 1 < length and text[index : index + 2] != "*/":
                if text[index] == "\n":
                    line += 1
                index += 1
            index = min(length, index + 2)
            continue
        if char in {"'", '"', "`"}:
            quote = char
            start = index
            start_line = line
            index += 1
            value: list[str] = []
            while index < length:
                current = text[index]
                if current == "\\":
                    if index + 1 >= length:
                        index += 1
                        break
                    escaped = text[index + 1]
                    value.append({"n": "\n", "r": "\r", "t": "\t"}.get(escaped, escaped))
                    if escaped == "\n":
                        line += 1
                    index += 2
                    continue
                if current == quote:
                    index += 1
                    break
                if current == "\n":
                    line += 1
                    if quote != "`":
                        index += 1
                        break
                value.append(current)
                index += 1
            produced += 1
            yield Token("string", "".join(value), start_line, start, index)
            continue
        if char.isalpha() or char in {"_", "$"}:
            start = index
            index += 1
            while index < length and (
                text[index].isalnum() or text[index] in {"_", "$"}
            ):
                index += 1
            produced += 1
            yield Token("identifier", text[start:index], line, start, index)
            continue
        if char.isdigit():
            start = index
            index += 1
            while index < length and (
                text[index].isdigit() or text[index] in {"_", "."}
            ):
                index += 1
            produced += 1
            yield Token("number", text[start:index], line, start, index)
            continue
        operator = next(
            (
                candidate
                for candidate in _MULTI_CHARACTER_OPERATORS
                if text.startswith(candidate, index)
            ),
            None,
        )
        if operator is not None:
            produced += 1
            yield Token(
                "punctuation", operator, line, index, index + len(operator)
            )
            index += len(operator)
            continue
        produced += 1
        yield Token("punctuation", char, line, index, index + 1)
        index += 1

