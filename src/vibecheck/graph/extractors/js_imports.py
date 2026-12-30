"""Token-based JS/TS import extraction and deterministic local resolution."""

from __future__ import annotations

import posixpath
from collections.abc import Sequence
from pathlib import PurePosixPath

from vibecheck.filesystem import FileIndex, SourceFile
from vibecheck.graph.extractors.js_lexer import Token, iter_tokens
from vibecheck.graph.extractors.manifests import record_file_warning
from vibecheck.graph.extractors.python import ImportRef
from vibecheck.models import normalize_relative_path

_JS_SUFFIXES = (".js", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".mjs", ".cjs")
_RESOLUTION_SUFFIXES = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
_INDEX_SUFFIXES = (".ts", ".tsx", ".js", ".jsx")


def _string_after(tokens: Sequence[Token], index: int) -> Token | None:
    if index + 1 < len(tokens) and tokens[index + 1].kind == "string":
        return tokens[index + 1]
    return None


def _static_from_specifier(tokens: Sequence[Token], start: int) -> Token | None:
    cursor = start + 1
    limit = min(len(tokens), start + 100)
    while cursor < limit:
        token = tokens[cursor]
        if token.value == ";":
            return None
        if token.value == "from":
            return _string_after(tokens, cursor)
        if cursor > start + 1 and token.value in {"import", "export"}:
            return None
        cursor += 1
    return None


def _iter_js_imports(
    source: SourceFile,
    *,
    max_tokens: int = 200_000,
) -> tuple[tuple[ImportRef, ...], bool]:
    """Extract imports and report whether the token guard was reached."""
    tokens = list(iter_tokens(source.text, max_tokens=max_tokens + 1))
    truncated = len(tokens) > max_tokens
    if truncated:
        tokens = tokens[:max_tokens]
    refs: list[tuple[int, ImportRef]] = []
    for index, token in enumerate(tokens):
        if token.kind != "identifier":
            continue
        previous_is_dot = index > 0 and tokens[index - 1].value == "."
        if previous_is_dot:
            continue
        if token.value == "require":
            if (
                index + 2 < len(tokens)
                and tokens[index + 1].value == "("
                and tokens[index + 2].kind == "string"
            ):
                specifier = tokens[index + 2].value
                refs.append(
                    (
                        index,
                        ImportRef(
                            module=specifier,
                            specifier=specifier,
                            file=source.relative,
                            line=token.line,
                            dynamic=True,
                        ),
                    )
                )
            continue
        if token.value == "import":
            if index + 1 < len(tokens) and tokens[index + 1].value == "(":
                string_index = index + 2
                if string_index < len(tokens) and tokens[string_index].kind == "string":
                    specifier = tokens[string_index].value
                    refs.append(
                        (
                            index,
                            ImportRef(
                                module=specifier,
                                specifier=specifier,
                                file=source.relative,
                                line=token.line,
                                dynamic=True,
                            ),
                        )
                    )
                continue
            side_effect = _string_after(tokens, index)
            if side_effect is not None:
                refs.append(
                    (
                        index,
                        ImportRef(
                            module=side_effect.value,
                            specifier=side_effect.value,
                            file=source.relative,
                            line=token.line,
                        ),
                    )
                )
                continue
            specifier_token = _static_from_specifier(tokens, index)
            if specifier_token is not None:
                refs.append(
                    (
                        index,
                        ImportRef(
                            module=specifier_token.value,
                            specifier=specifier_token.value,
                            file=source.relative,
                            line=token.line,
                        ),
                    )
                )
            continue
        if token.value == "export":
            specifier_token = _static_from_specifier(tokens, index)
            if specifier_token is not None:
                refs.append(
                    (
                        index,
                        ImportRef(
                            module=specifier_token.value,
                            specifier=specifier_token.value,
                            file=source.relative,
                            line=token.line,
                        ),
                    )
                )
    ordered = sorted(
        refs,
        key=lambda item: (
            item[1].file,
            item[1].line,
            item[0],
            item[1].specifier,
        ),
    )
    return tuple(ref for _, ref in ordered), truncated


def iter_js_imports(source: SourceFile) -> tuple[ImportRef, ...]:
    """Extract static, CommonJS, and dynamic imports from one JS/TS source."""
    return _iter_js_imports(source)[0]


def extract_js_imports(files: FileIndex) -> tuple[ImportRef, ...]:
    """Extract imports from every indexed JS/TS file."""
    refs: list[ImportRef] = []
    for source in files.iter_text(_JS_SUFFIXES):
        extracted, truncated = _iter_js_imports(source)
        if truncated:
            files.incomplete = True
            record_file_warning(
                files,
                f"JS token limit reached while parsing {source.relative}",
            )
        refs.extend(extracted)
    return tuple(
        sorted(
            refs,
            key=lambda ref: (ref.file, ref.line, ref.specifier, ref.dynamic),
        )
    )


def _candidate_paths(base: str) -> tuple[str, ...]:
    candidates = [base]
    candidates.extend(f"{base}{suffix}" for suffix in _RESOLUTION_SUFFIXES)
    candidates.extend(f"{base}/index{suffix}" for suffix in _INDEX_SUFFIXES)
    return tuple(candidates)


def resolve_js_import(ref: ImportRef, files: FileIndex) -> str | None:
    """Resolve a relative JS/TS import against indexed files only."""
    specifier = ref.specifier or ref.module
    if not specifier.startswith("."):
        return None
    source_file = normalize_relative_path(ref.file)
    if source_file is None:
        return None
    parent = PurePosixPath(source_file).parent
    joined = posixpath.normpath(str(parent / specifier))
    if joined in {".", ".."} or joined.startswith("../"):
        return None
    normalized = normalize_relative_path(joined)
    if normalized is None:
        return None
    indexed = {source.relative for source in files.all_files}
    for candidate in _candidate_paths(normalized):
        normalized_candidate = normalize_relative_path(candidate)
        if normalized_candidate and normalized_candidate in indexed:
            return normalized_candidate
    return None


__all__ = [
    "extract_js_imports",
    "iter_js_imports",
    "resolve_js_import",
]
