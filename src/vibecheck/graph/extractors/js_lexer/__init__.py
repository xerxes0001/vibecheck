"""Small JavaScript/TypeScript lexer shared by checks and graph extraction."""

from __future__ import annotations

from vibecheck.graph.extractors.js_lexer.helpers import (
    comment_lines,
    js_function_span_for,
    js_function_spans,
    js_property_value,
    lex_lines,
    matching_back,
    matching_index,
    strip_comments_and_strings,
)
from vibecheck.graph.extractors.js_lexer.models import (
    JsFunctionSpan,
    LexLine,
    Token,
)
from vibecheck.graph.extractors.js_lexer.tokens import iter_tokens

__all__ = [
    "JsFunctionSpan",
    "LexLine",
    "Token",
    "comment_lines",
    "iter_tokens",
    "js_function_span_for",
    "js_function_spans",
    "js_property_value",
    "lex_lines",
    "matching_back",
    "matching_index",
    "strip_comments_and_strings",
]
