"""Higher-level JavaScript token and source helpers."""

from __future__ import annotations

from collections.abc import Iterator, Sequence

from vibecheck.graph.extractors.js_lexer.models import JsFunctionSpan, LexLine, Token


def strip_comments_and_strings(text: str, *, preserve_quotes: bool = False) -> str:
    """Blank comments and string contents while preserving line layout."""
    output: list[str] = []
    index = 0
    length = len(text)
    quote = ""
    while index < length:
        char = text[index]
        next_char = text[index + 1] if index + 1 < length else ""
        if quote:
            if char == "\\":
                if index + 1 < length:
                    output.append(" " if text[index + 1] == "\n" else "  ")
                    if text[index + 1] == "\n":
                        output.append("\n")
                    index += 2
                else:
                    output.append(" ")
                    index += 1
                continue
            if char == quote:
                output.append(quote if preserve_quotes else " ")
                quote = ""
                index += 1
                continue
            if char == "\n":
                output.append("\n")
                if quote != "`":
                    quote = ""
                index += 1
                continue
            output.append(" ")
            index += 1
            continue
        if char == "/" and next_char == "/":
            output.append("  ")
            index += 2
            while index < length and text[index] not in "\r\n":
                output.append(" ")
                index += 1
            continue
        if char == "/" and next_char == "*":
            output.append("  ")
            index += 2
            while index < length:
                if text[index] == "\n":
                    output.append("\n")
                    index += 1
                elif text.startswith("*/", index):
                    output.append("  ")
                    index += 2
                    break
                else:
                    output.append(" ")
                    index += 1
            continue
        if char in {"'", '"', "`"}:
            quote = char
            output.append(char if preserve_quotes else " ")
            index += 1
            continue
        output.append(char)
        index += 1
    return "".join(output)


def lex_lines(text: str) -> tuple[LexLine, ...]:
    """Split JS/TS source into per-line code and comment views."""
    code_lines: list[list[str]] = [[]]
    comment_lines: list[list[str]] = [[]]
    mode = "code"
    quote = ""
    can_span = False
    index = 0
    length = len(text)

    def blank_code(count: int = 1) -> None:
        code_lines[-1].append(" " * count)

    def newline() -> None:
        code_lines[-1].append("\n")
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
        if mode == "block_comment":
            if character == "\n":
                newline()
                index += 1
                continue
            if text.startswith("*/", index):
                blank_code(2)
                index += 2
                mode = "code"
                continue
            code_lines[-1].append(" ")
            comment_lines[-1].append(character)
            index += 1
            continue
        if mode == "string":
            if character == "\n":
                newline()
                if not can_span:
                    mode = "code"
                index += 1
                continue
            if character == "\\" and index + 1 < length:
                if text[index + 1] == "\n":
                    blank_code()
                    newline()
                    index += 2
                    continue
                blank_code(2)
                index += 2
                continue
            if character == quote:
                blank_code()
                index += 1
                mode = "code"
                can_span = False
                continue
            blank_code()
            index += 1
            continue

        if character == "\n":
            newline()
            index += 1
            continue
        if text.startswith("//", index):
            blank_code(2)
            index += 2
            mode = "line_comment"
            continue
        if text.startswith("/*", index):
            blank_code(2)
            index += 2
            mode = "block_comment"
            continue
        if character in {"'", '"', "`"}:
            blank_code()
            quote = character
            can_span = character == "`"
            mode = "string"
            index += 1
            continue
        code_lines[-1].append(character)
        index += 1

    if len(code_lines) > 1 and not code_lines[-1] and not comment_lines[-1]:
        code_lines.pop()
        comment_lines.pop()

    return tuple(
        LexLine(code="".join(code_part), comment="".join(comment_part))
        for code_part, comment_part in zip(code_lines, comment_lines, strict=True)
    )


def comment_lines(text: str) -> Iterator[tuple[int, str]]:
    """Yield 1-based line numbers and comment text outside string literals."""
    for number, source_line in enumerate(lex_lines(text), start=1):
        if source_line.comment:
            yield number, source_line.comment


def matching_index(tokens: Sequence[Token], start: int, opening: str, closing: str) -> int | None:
    """Return the matching closing token at or after *start*."""
    depth = 0
    for index in range(start, len(tokens)):
        if tokens[index].value == opening:
            depth += 1
        elif tokens[index].value == closing:
            depth -= 1
            if depth == 0:
                return index
    return None


def matching_back(tokens: Sequence[Token], start: int, opening: str, closing: str) -> int | None:
    """Return the matching opening token at or before *start*."""
    depth = 0
    for index in range(start, -1, -1):
        if tokens[index].value == closing:
            depth += 1
        elif tokens[index].value == opening:
            depth -= 1
            if depth == 0:
                return index
    return None


def _body_end(tokens: Sequence[Token], body_start: int) -> int | None:
    if body_start >= len(tokens):
        return None
    if tokens[body_start].value == "{":
        return matching_index(tokens, body_start, "{", "}")
    line = tokens[body_start].line
    cursor = body_start
    while cursor < len(tokens):
        value = tokens[cursor].value
        if value in {";", ")", "}"} or (
            cursor > body_start and tokens[cursor].line > line
        ):
            return cursor - 1
        cursor += 1
    return len(tokens) - 1


def js_function_spans(tokens: Sequence[Token]) -> tuple[JsFunctionSpan, ...]:
    """Return deterministic token ranges for named JS/TS function bodies."""
    spans: list[JsFunctionSpan] = []
    for index, token in enumerate(tokens):
        if token.kind != "identifier":
            continue
        previous = tokens[index - 1].value if index > 0 else ""
        if previous == "function" and index + 1 < len(tokens):
            paren = next(
                (
                    cursor
                    for cursor in range(index + 1, min(len(tokens), index + 6))
                    if tokens[cursor].value == "("
                ),
                None,
            )
            if paren is None:
                continue
            close_paren = matching_index(tokens, paren, "(", ")")
            if close_paren is None:
                continue
            brace = next(
                (
                    cursor
                    for cursor in range(
                        close_paren + 1, min(len(tokens), close_paren + 40)
                    )
                    if tokens[cursor].value == "{"
                ),
                None,
            )
            if brace is None:
                continue
            end = matching_index(tokens, brace, "{", "}")
            if end is not None:
                spans.append(
                    JsFunctionSpan(
                        start_index=index,
                        end_index=end,
                        symbol=token.value,
                        start_line=token.line,
                        end_line=tokens[end].line,
                    )
                )
            continue
        if index + 1 >= len(tokens) or tokens[index + 1].value != "=":
            continue
        cursor = index + 2
        if cursor < len(tokens) and tokens[cursor].value == "async":
            cursor += 1
        if cursor < len(tokens) and tokens[cursor].value == "function":
            paren = next(
                (
                    candidate
                    for candidate in range(
                        cursor + 1, min(len(tokens), cursor + 8)
                    )
                    if tokens[candidate].value == "("
                ),
                None,
            )
            if paren is None:
                continue
            close_paren = matching_index(tokens, paren, "(", ")")
            if close_paren is None:
                continue
            cursor = close_paren + 1
        else:
            arrow = None
            depth = 0
            for candidate in range(cursor, min(len(tokens), cursor + 80)):
                value = tokens[candidate].value
                if value in {"(", "[", "{"}:
                    depth += 1
                elif value in {")", "]", "}"}:
                    depth = max(0, depth - 1)
                elif value == "=>" and depth == 0:
                    arrow = candidate
                    break
                elif value == ";" and depth == 0:
                    break
            if arrow is None:
                continue
            cursor = arrow + 1
        end = _body_end(tokens, cursor)
        if end is None:
            continue
        spans.append(
            JsFunctionSpan(
                start_index=index,
                end_index=end,
                symbol=token.value,
                start_line=token.line,
                end_line=tokens[end].line,
            )
        )
    return tuple(spans)


def js_function_span_for(spans: Sequence[JsFunctionSpan], token_index: int) -> JsFunctionSpan | None:
    """Return the smallest named function span containing *token_index*."""
    containing = [span for span in spans if span.start_index <= token_index <= span.end_index]
    if not containing:
        return None
    return min(containing, key=lambda span: (span.end_index - span.start_index, span.start_line, span.symbol))


def js_property_value(tokens: Sequence[Token], index: int) -> tuple[str | None, Token | None]:
    """Read a literal object-property key and its following value token."""
    if index < 0 or index >= len(tokens):
        return None, None
    key_token = tokens[index]
    if key_token.kind not in {"identifier", "string"}:
        return None, None
    colon = index + 1
    if colon >= len(tokens) or tokens[colon].value != ":":
        return None, None
    value_index = colon + 1
    return key_token.value.lower(), (tokens[value_index] if value_index < len(tokens) else None)


