"""Project-name detection shared by supply-chain checks and RepoGraph."""

from __future__ import annotations

import tomllib

from vibecheck.filesystem import FileIndex


def declared_project_names(files: FileIndex) -> frozenset[str]:
    """Return normalized ``project.name`` values from indexed pyproject files."""
    names: set[str] = set()
    for source in files.iter_text((".toml",)):
        if source.path.name != "pyproject.toml":
            continue
        try:
            data = tomllib.loads(source.text)
        except tomllib.TOMLDecodeError:
            continue
        project = data.get("project")
        if not isinstance(project, dict):
            continue
        raw_name = project.get("name")
        if isinstance(raw_name, str) and raw_name.strip():
            names.add(raw_name.strip().lower().replace("-", "_"))
    return frozenset(names)


__all__ = ["declared_project_names"]
