"""Read-only project detection: languages, frameworks, and manifest files."""

from __future__ import annotations

import re
from pathlib import Path

from vibecheck.config import load_config
from vibecheck.filesystem import FileIndex, build_file_index
from vibecheck.ignore import load_ignore_matcher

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


def _languages_from_extensions(index: FileIndex) -> list[str]:
    """Infer languages from file extensions, without reading file contents."""
    seen: dict[str, int] = {}
    for source in index.all_files:
        language = EXTENSIONS.get(source.path.suffix.lower())
        if language:
            seen[language] = seen.get(language, 0) + 1
    return [name for name, _ in sorted(seen.items(), key=lambda kv: (-kv[1], kv[0]))]


def detect_from_index(index: FileIndex) -> dict[str, list[str]]:
    """Inspect an already-built snapshot for languages and manifests."""
    top_level = {
        source.relative: source.text
        for source in index.all_files
        if "/" not in source.relative
    }
    languages: list[str] = []
    package_files: list[str] = []
    manifest_texts: list[str] = []

    for filename in PYTHON_MANIFESTS:
        text = top_level.get(filename)
        if text is not None:
            package_files.append(filename)
            manifest_texts.append(text)
            if "python" not in languages:
                languages.append("python")

    for filename in JS_MANIFESTS:
        text = top_level.get(filename)
        if text is not None:
            package_files.append(filename)
            manifest_texts.append(text)
            if "javascript" not in languages:
                languages.append("javascript")

    manifest_text = "\n".join(manifest_texts)
    frameworks = [
        name
        for name in FRAMEWORKS
        if re.search(rf"\b{re.escape(name)}\b", manifest_text, re.IGNORECASE)
    ]

    if not languages:
        languages = _languages_from_extensions(index)

    return {
        "languages": languages,
        "frameworks": frameworks,
        "package_files": package_files,
    }


def detect(root: str | Path) -> dict[str, list[str]]:
    """Inspect *root* and report languages, frameworks, and manifest files.

    Only reads files inside *root*; nothing is imported, executed, or installed.
    """
    root_path = Path(root)
    if not root_path.exists():
        return {"languages": [], "frameworks": [], "package_files": []}
    config_root = root_path if root_path.is_dir() else root_path.parent
    config = load_config(config_root)
    file_target = None if root_path.is_dir() else root_path.name
    matcher = load_ignore_matcher(config_root, config, file_target=file_target)
    index = build_file_index(root_path, config=config, matcher=matcher)
    return detect_from_index(index)


__all__ = ["detect", "detect_from_index"]
