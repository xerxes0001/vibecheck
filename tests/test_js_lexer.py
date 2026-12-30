"""Tests for the shared JavaScript/TypeScript lexer."""

from __future__ import annotations

from vibecheck.checks._js_lexer import (
    Token,
    comment_lines,
    iter_tokens,
    lex_lines,
    strip_comments_and_strings,
)


def test_iter_tokens_preserves_offsets_and_multi_character_operators():
    text = 'a === "x"'

    assert list(iter_tokens(text)) == [
        Token("identifier", "a", 1, 0, 1),
        Token("punctuation", "===", 1, 2, 5),
        Token("string", "x", 1, 6, 9),
    ]


def test_iter_tokens_skips_comments_and_decodes_escapes():
    text = 'const value = "line\\nnext"; // ignored\nconst n = 42;'

    tokens = list(iter_tokens(text))

    assert [(token.kind, token.value, token.line) for token in tokens] == [
        ("identifier", "const", 1),
        ("identifier", "value", 1),
        ("punctuation", "=", 1),
        ("string", "line\nnext", 1),
        ("punctuation", ";", 1),
        ("identifier", "const", 2),
        ("identifier", "n", 2),
        ("punctuation", "=", 2),
        ("number", "42", 2),
        ("punctuation", ";", 2),
    ]


def test_iter_tokens_respects_the_token_limit():
    assert [token.value for token in iter_tokens("a b c", max_tokens=2)] == ["a", "b"]


def test_comment_lines_extracts_comments_without_false_hits_in_strings():
    text = (
        'const marker = "// TODO inside string";\n'
        "// TODO: real\n"
        "/* FIXME: block */\n"
        "const value = `// HACK in template`; // visible\n"
    )

    assert list(comment_lines(text)) == [
        (2, " TODO: real"),
        (3, " FIXME: block "),
        (4, " visible"),
    ]


def test_strip_comments_and_strings_preserves_line_shape():
    text = 'x="hi"; // note\n'

    assert strip_comments_and_strings(text) == "x=    ;        \n"
    assert strip_comments_and_strings(text, preserve_quotes=True) == (
        'x="  ";        \n'
    )


def test_strip_comments_and_strings_preserves_multiline_layout():
    text = "a; /* x\ny */ b;"

    assert strip_comments_and_strings(text) == "a;     \n     b;"


def test_lex_lines_separates_code_and_comment_views():
    text = (
        'const x = "a // hidden"; // visible\n'
        "/* block\n"
        "continued */ const y = `t`;\n"
    )

    lexed = lex_lines(text)

    assert len(lexed) == 3
    assert "hidden" not in lexed[0].code
    assert lexed[0].comment == " visible"
    assert lexed[1].comment == " block"
    assert lexed[2].comment == "continued "
    assert "const y" in lexed[2].code
