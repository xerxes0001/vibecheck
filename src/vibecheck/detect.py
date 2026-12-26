"""Read-only project detection: languages, frameworks, and manifest files."""

from __future__ import annotations

import re
from pathlib import Path

PYTHON_MANIFESTS = ("pyproject.toml", "requirements.txt")
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".mypy_cache"}
EXTENSIONS = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".go": "go",
    ".rs": "rust",
    ".rb": "ruby",
    ".java": "java",
}
JS_MANIFESTS = ("package.json",)
FRAMEWORKS = ("django", "flask", "fastapi", "react", "next", "express", "vue")


def _read_text(path: Path) -> str:
    """Read a manifest as text, tolerating unusual encodings."""
    return path.read_text(encoding="utf-8", errors="replace")


def _languages_from_extensions(root: Path) -> list[str]:
    """Infer languages from file extensions, without reading file contents."""
    seen: dict[str, int] = {}
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        language = EXTENSIONS.get(path.suffix.lower())
        if language:
            seen[language] = seen.get(language, 0) + 1
    return [name for name, _ in sorted(seen.items(), key=lambda kv: (-kv[1], kv[0]))]


def detect(root: str | Path) -> dict[str, list[str]]:
    """Inspect *root* and report languages, frameworks, and manifest files.

    Only reads files at the top level of *root*; nothing is imported,
    executed, or installed.
    """
    root_path = Path(root)
    languages: list[str] = []
    package_files: list[str] = []
    manifest_texts: list[str] = []

    for filename in PYTHON_MANIFESTS:
        path = root_path / filename
        if path.is_file():
            package_files.append(filename)
            manifest_texts.append(_read_text(path))
            if "python" not in languages:
                languages.append("python")

    for filename in JS_MANIFESTS:
        path = root_path / filename
        if path.is_file():
            package_files.append(filename)
            manifest_texts.append(_read_text(path))
            if "javascript" not in languages:
                languages.append("javascript")

    manifest_text = "\n".join(manifest_texts)
    frameworks = [
        name
        for name in FRAMEWORKS
        if re.search(rf"\b{re.escape(name)}\b", manifest_text, re.IGNORECASE)
    ]

    # No manifest at the top level: fall back to what the source files
    # themselves say. Detection stays read-only, so this only looks at names.
    if not languages:
        languages = _languages_from_extensions(root_path)

    return {
        "languages": languages,
        "frameworks": frameworks,
        "package_files": package_files,
    }
