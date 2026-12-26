"""Check 1: a package is imported but never declared as a dependency."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

from vibecheck.checks.base import (
    SourceFile,
    fix_prompt_for,
    iter_files,
    make_finding,
    parse_python,
)
from vibecheck.models import Confidence, Finding, Severity

_MANIFESTS = ("pyproject.toml", "requirements.txt", "setup.py", "setup.cfg", "Pipfile")


def _declared_packages(root: Path) -> set[str]:
    """Every dependency name the project declares, normalised."""
    names: set[str] = set()

    requirements = root / "requirements.txt"
    if requirements.is_file():
        for raw in requirements.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue
            for separator in ("==", ">=", "<=", "~=", "!=", ">", "<", "["):
                line = line.split(separator, 1)[0]
            name = line.strip().lower().replace("_", "-")
            if name:
                names.add(name)

    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        text = pyproject.read_text(encoding="utf-8", errors="replace")
        in_dependencies = False
        for raw in text.splitlines():
            line = raw.strip()
            if line.startswith("dependencies") and "[" in line:
                in_dependencies = True
                continue
            if in_dependencies:
                if line.startswith("]"):
                    in_dependencies = False
                    continue
                candidate = line.strip('",').split("=")[0].strip()
                for separator in (">=", "<=", "==", "~=", ">", "<", "["):
                    candidate = candidate.split(separator, 1)[0]
                candidate = candidate.strip().lower().replace("_", "-")
                if candidate:
                    names.add(candidate)

    for filename in ("setup.py", "setup.cfg", "Pipfile"):
        path = root / filename
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace").lower()
        for token in ("install_requires", "dependencies", "packages"):
            if token in text:
                break
        names.update(
            part.strip().strip('",\'').lower().replace("_", "-")
            for part in text.replace("\n", " ").split(",")
            if part.strip()
        )

    return names


def _local_modules(root: Path) -> set[str]:
    """Module names that exist inside the project itself."""
    local: set[str] = set()
    for path in root.rglob("*.py"):
        if any(part in {".venv", "venv", "node_modules", ".git"} for part in path.parts):
            continue
        local.add(path.stem.lower())
        if path.name == "__init__.py":
            local.add(path.parent.name.lower())
    return local


def _top_level(module: str) -> str:
    return module.split(".", 1)[0]


class UndeclaredImportsCheck:
    """Report imports of packages the project never declares."""

    name = "undeclared-imports"

    def run(self, root: str | Path) -> list[Finding]:
        root_path = Path(root)
        if not any((root_path / name).is_file() for name in _MANIFESTS):
            return []

        declared = _declared_packages(root_path)
        local = _local_modules(root_path)
        stdlib = set(sys.stdlib_module_names)
        findings: list[Finding] = []
        seen: set[tuple[str, str]] = set()

        for source in iter_files(root_path, (".py",)):
            tree = parse_python(source)
            if tree is None:
                continue
            for node in ast.walk(tree):
                modules: list[str] = []
                if isinstance(node, ast.Import):
                    modules = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    modules = [node.module]
                for module in modules:
                    top = _top_level(module).lower()
                    if (
                        not top
                        or top in stdlib
                        or top in local
                        or top.replace("_", "-") in declared
                        or top in declared
                    ):
                        continue
                    key = (source.relative, top)
                    if key in seen:
                        continue
                    seen.add(key)
                    location = f"{source.relative}:{getattr(node, 'lineno', 0)}"
                    findings.append(
                        make_finding(
                            check=self.name,
                            rule="undeclared-import",
                            title=f"{top} is imported but not declared as a dependency",
                            severity=Severity.HIGH,
                            confidence=Confidence.MEDIUM,
                            file=source.relative,
                            line=getattr(node, "lineno", None),
                            explanation=(
                                f"{source.relative} imports {module}, but {top} does not "
                                "appear in the project's declared dependencies."
                            ),
                            impact=(
                                "On a fresh machine the import fails with ModuleNotFoundError, "
                                "so the app will not start even though it works on the machine "
                                "where the package happens to be installed."
                            ),
                            fix_prompt=fix_prompt_for(
                                location,
                                f"add {top} to the project's dependencies (pyproject.toml or "
                                "requirements.txt) at the version the code needs, or remove the "
                                "import if it is not used.",
                            ),
                        )
                    )
        return findings


undeclared_imports_check = UndeclaredImportsCheck()
