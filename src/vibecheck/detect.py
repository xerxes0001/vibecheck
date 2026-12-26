"""Read-only project detection: languages, frameworks, and manifest files."""

from __future__ import annotations

import re
from pathlib import Path

PYTHON_MANIFESTS = ("pyproject.toml", "requirements.txt")
JS_MANIFESTS = ("package.json",)
FRAMEWORKS = ("django", "flask", "fastapi", "react", "next", "express", "vue")


def _read_text(path: Path) -> str:
    """Read a manifest as text, tolerating unusual encodings."""
    return path.read_text(encoding="utf-8", errors="replace")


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

    return {
        "languages": languages,
        "frameworks": frameworks,
        "package_files": package_files,
    }
