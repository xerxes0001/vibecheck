"""Compatibility re-exports for the shared JavaScript/TypeScript lexer."""

from vibecheck.graph.extractors.js_lexer import (
    LexLine,
    Token,
    comment_lines,
    iter_tokens,
    lex_lines,
    strip_comments_and_strings,
)

__all__ = [
    "LexLine",
    "Token",
    "comment_lines",
    "iter_tokens",
    "lex_lines",
    "strip_comments_and_strings",
]
