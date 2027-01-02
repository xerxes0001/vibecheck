"""Git diff parsing and safe source-file helpers."""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path, PurePosixPath
from typing import Final

from vibecheck._diff_models import (
    ChangedFile,
    ChangeStatus,
    DiffHunk,
    DiffLine,
)

_HUNK_HEADER = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_GIT_ESCAPE_BYTES: Final[dict[str, bytes]] = {
    "a": b"\a", "b": b"\b", "t": b"\t", "n": b"\n", "v": b"\v",
    "f": b"\f", "r": b"\r", '"': b'"', "\\": b"\\",
}


def _normalize_git_path(raw: str | None) -> str | None:
    """Normalize a POSIX path from Git without rewriting literal backslashes."""
    if raw is None:
        return None
    text = raw
    while text.startswith("./"):
        text = text[2:]
    while "//" in text:
        text = text.replace("//", "/")
    if text.endswith("/") and text != "/":
        text = text.rstrip("/")
    if text in {"", ".", "/"} or text.startswith("/") or "\0" in text:
        return None
    parts = PurePosixPath(text).parts
    if not parts or any(part in ("", "..") for part in parts):
        return None
    return text


def _literal_pathspec(scope: str) -> str:
    return f":(literal){scope}"


def _path_within_scope(path: str, scope: str | None) -> bool:
    return True if scope is None else path == scope or path.startswith(scope + "/")


def _decode_git_quoted_path(raw: str) -> str | None:
    if len(raw) < 2 or raw[0] != '"' or raw[-1] != '"':
        return None
    data = bytearray()
    index = 1
    end = len(raw) - 1
    while index < end:
        character = raw[index]
        if character != "\\":
            data.extend(character.encode("utf-8"))
            index += 1
            continue
        index += 1
        if index >= end:
            return None
        escape = raw[index]
        mapped = _GIT_ESCAPE_BYTES.get(escape)
        if mapped is not None:
            data.extend(mapped)
            index += 1
            continue
        if escape in "01234567":
            digits = escape
            index += 1
            while index < end and len(digits) < 3 and raw[index] in "01234567":
                digits += raw[index]
                index += 1
            data.append(int(digits, 8))
            continue
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("utf-8", errors="replace")

def _quoted_token_end(text: str) -> int | None:
    index = 1
    while index < len(text):
        character = text[index]
        if character == "\\":
            index += 2
            continue
        if character == '"':
            return index + 1
        index += 1
    return None


def _diff_header_path(token: str) -> str | None:
    text = token.rstrip("\r\n")
    if text.startswith('"'):
        decoded = _decode_git_quoted_path(text)
        if decoded is None:
            return None
    else:
        decoded = text
    if decoded.startswith(("a/", "b/")):
        decoded = decoded[2:]
    return _normalize_git_path(decoded)


def _parse_git_line_path(raw: str) -> str | None:
    text = raw.rstrip("\r\n")
    if text.startswith('"'):
        decoded = _decode_git_quoted_path(text)
        if decoded is None:
            return None
        return _normalize_git_path(decoded)
    return _normalize_git_path(text)


def _parse_diff_path(raw: str) -> str | None:
    text = raw.rstrip("\r\n")
    if "\t" in text:
        text = text.split("\t", 1)[0]
    if text == "/dev/null":
        return None
    if text.startswith('"'):
        decoded = _decode_git_quoted_path(text)
        if decoded is None:
            return None
        text = decoded
    if text.startswith(("a/", "b/")):
        text = text[2:]
    return _normalize_git_path(text)


def _paths_from_diff_header(rest: str) -> tuple[str | None, str | None]:
    rest = rest.rstrip("\r\n")
    if not rest:
        return None, None
    if rest.startswith('"'):
        end = _quoted_token_end(rest)
        if end is None:
            return None, None
        first = rest[:end]
        remainder = rest[end:]
        if not remainder.startswith(" "):
            return None, None
        second = remainder[1:]
        return _diff_header_path(first), _diff_header_path(second)
    position = rest.find(" b/")
    while position != -1:
        old_path = _diff_header_path(rest[:position])
        new_path = _diff_header_path(rest[position + 1 :])
        if old_path is not None and new_path is not None and old_path == new_path:
            return old_path, new_path
        position = rest.find(" b/", position + 1)
    return None, None


def _decode(data: bytes) -> str: return data.decode("utf-8", errors="replace")


def _safe_source_path(root: Path, relative: str) -> Path | None:
    normalized = _normalize_git_path(relative)
    if normalized is None:
        return None
    root_resolved = root.resolve()
    candidate = root / normalized
    try:
        if candidate.is_symlink():
            return None
        resolved = candidate.resolve()
        resolved.relative_to(root_resolved)
    except (OSError, ValueError):
        return None
    return candidate


def _safe_source_size(root: Path, relative: str) -> int | None:
    candidate = _safe_source_path(root, relative)
    if candidate is None:
        return None
    try:
        info = os.lstat(candidate)
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode):
        return None
    return info.st_size


def _read_source_text(root: Path, relative: str) -> tuple[str, bool] | None:
    from vibecheck import diff as diff_module
    max_source_bytes = diff_module.MAX_SOURCE_BYTES
    candidate = _safe_source_path(root, relative)
    if candidate is None:
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(candidate, flags)
    except OSError:
        return None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            return None
        with os.fdopen(descriptor, "rb", closefd=False) as handle:
            data = handle.read(max_source_bytes + 1)
    except OSError:
        return None
    finally:
        os.close(descriptor)
    truncated = len(data) > max_source_bytes
    if truncated:
        data = data[:max_source_bytes]
    return data.decode("utf-8", errors="replace"), truncated


def _finalize_file(*, path: str, old_path: str | None, status: ChangeStatus, hunks: list[DiffHunk], binary: bool, root: Path, old_oid: str = "") -> ChangedFile | None:
    normalized_path = _normalize_git_path(path)
    if normalized_path is None:
        return None
    old_content = ""
    new_content = ""
    truncated = False
    if status is ChangeStatus.DELETED:
        old_content = "\n".join(line.text for hunk in hunks for line in hunk.removed_lines)
        if old_content:
            old_content += "\n"
    elif not binary:
        content = _read_source_text(root, normalized_path)
        if content is not None:
            new_content, truncated = content
    return ChangedFile(
        path=normalized_path,
        old_path=_normalize_git_path(old_path),
        status=status,
        hunks=tuple(hunks),
        new_content=new_content,
        old_content=old_content,
        old_oid=old_oid,
        binary=binary,
        truncated=truncated,
    )


def _parse_unified_diff(text: str, root: Path) -> list[ChangedFile]:
    changed: list[ChangedFile] = []
    current: dict[str, object] | None = None
    hunk_builders: list[dict[str, object]] = []

    def flush() -> None:
        nonlocal current, hunk_builders
        if current is None:
            return
        hunks = [DiffHunk(old_start=int(builder["old_start"]), old_count=int(builder["old_count"]),
                          new_start=int(builder["new_start"]), new_count=int(builder["new_count"]),
                          lines=tuple(builder["lines"])) for builder in hunk_builders]
        path = current.get("new_path") or current.get("old_path") or current.get("header_path")
        if isinstance(path, str):
            status = current.get("status")
            if not isinstance(status, ChangeStatus):
                status = ChangeStatus.DELETED if current.get("new_path") is None else ChangeStatus.ADDED if current.get("old_path") is None else ChangeStatus.MODIFIED
            old_path, old_oid = current.get("old_path"), current.get("old_oid")
            finalized = _finalize_file(path=path, old_path=old_path if isinstance(old_path, str) else None,
                status=status, hunks=hunks, binary=bool(current.get("binary")), root=root,
                old_oid=old_oid if isinstance(old_oid, str) else "")
            if finalized is not None:
                changed.append(finalized)
        current = None
        hunk_builders = []

    for raw_line in text.splitlines():
        line = raw_line.rstrip("\r")
        if line.startswith("diff --git "):
            flush()
            old_header, new_header = _paths_from_diff_header(line[11:])
            current = {"old_path": old_header, "new_path": new_header, "header_path": new_header or old_header,
                       "status": None, "binary": False, "old_oid": ""}
            continue
        if current is None:
            continue
        if line.startswith("index "):
            match = re.match(r"^([0-9a-fA-F]+)\.\.([0-9a-fA-F]+)", line[6:])
            if match is not None:
                current["old_oid"] = match.group(1)
            continue
        if line.startswith("new file mode "):
            current["status"] = ChangeStatus.ADDED
            continue
        if line.startswith("deleted file mode "):
            current["status"] = ChangeStatus.DELETED
            continue
        if line.startswith("rename from "):
            current["status"], current["old_path"] = ChangeStatus.RENAMED, _parse_git_line_path(line[12:])
            continue
        if line.startswith("rename to "):
            current["status"], current["new_path"] = ChangeStatus.RENAMED, _parse_git_line_path(line[10:])
            continue
        if line.startswith("Binary files "):
            current["binary"] = True
            continue
        if line.startswith("--- "):
            current["old_path"] = _parse_diff_path(line[4:])
            continue
        if line.startswith("+++ "):
            current["new_path"] = _parse_diff_path(line[4:])
            continue
        if line.startswith("@@ "):
            match = _HUNK_HEADER.match(line)
            if match is None:
                continue
            old_start, old_count = int(match.group(1)), int(match.group(2)) if match.group(2) is not None else 1
            new_start, new_count = int(match.group(3)), int(match.group(4)) if match.group(4) is not None else 1
            hunk_builders.append({"old_start": old_start, "old_count": old_count, "new_start": new_start,
                                  "new_count": new_count, "lines": []})
            current["old_line"], current["new_line"] = old_start, new_start
            continue
        if not hunk_builders or line.startswith("\\"):
            continue
        if line == "":
            line = " "
        kind = line[0]
        if kind not in ("+", "-", " "):
            continue
        text_part = line[1:]
        old_value = current.get("old_line") if isinstance(current.get("old_line"), int) else None
        new_value = current.get("new_line") if isinstance(current.get("new_line"), int) else None
        if kind == "+":
            diff_line = DiffLine(kind="+", old_line=None, new_line=new_value, text=text_part)
            current["new_line"] = (new_value or 0) + 1
        elif kind == "-":
            diff_line = DiffLine(kind="-", old_line=old_value, new_line=None, text=text_part)
            current["old_line"] = (old_value or 0) + 1
        else:
            diff_line = DiffLine(kind=" ", old_line=old_value, new_line=new_value, text=text_part)
            current["old_line"], current["new_line"] = (old_value or 0) + 1, (new_value or 0) + 1
        hunk_lines = hunk_builders[-1]["lines"]
        if not isinstance(hunk_lines, list):
            raise TypeError("invalid diff hunk builder")
        hunk_lines.append(diff_line)
    flush()
    return changed


def _drop_partial_final_file(text: str) -> str:
    marker = "\ndiff --git "
    index = text.rfind(marker)
    if index != -1:
        return text[: index + 1]
    if text.startswith("diff --git "):
        return ""
    return text.rsplit("\n", 1)[0] if "\n" in text else ""

