"""Checks 7 and 8: environment variables, and a .env file left in git."""

from __future__ import annotations

import re
from pathlib import Path

from vibecheck.checks.base import fix_prompt_for, iter_files, make_finding
from vibecheck.models import Confidence, Finding, Severity

# os.environ["X"] / os.environ.get("X") / os.getenv("X")
_PY_ENV = re.compile(r"""(?:os\.environ(?:\.get)?\s*[\[(]\s*|os\.getenv\s*\(\s*)["']([A-Za-z_][A-Za-z0-9_]*)["']""")
# process.env.X / process.env["X"]
_JS_ENV = re.compile(r"""process\.env\.([A-Za-z_][A-Za-z0-9_]*)|process\.env\[\s*["']([A-Za-z_][A-Za-z0-9_]*)["']\s*\]""")


def _env_names_used(root: Path) -> dict[str, tuple[str, int]]:
    """Environment variable names used in code, with where they were first seen."""
    used: dict[str, tuple[str, int]] = {}
    for source in iter_files(root, (".py", ".js", ".jsx", ".ts", ".tsx")):
        for number, line in enumerate(source.text.splitlines(), start=1):
            for pattern in (_PY_ENV, _JS_ENV):
                for match in pattern.finditer(line):
                    name = match.group(1) or (match.group(2) if match.lastindex and match.lastindex > 1 else None)
                    if name and name not in used:
                        used[name] = (source.relative, number)
    return used


def _example_names(root: Path) -> set[str]:
    names: set[str] = set()
    for filename in (".env.example", ".env.sample", ".env.template"):
        path = root / filename
        if not path.is_file():
            continue
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            names.add(line.split("=", 1)[0].strip())
    return names


class EnvMissingFromExampleCheck:
    """Check 7: a variable the code reads is not in .env.example."""

    name = "env-missing-from-example"

    def run(self, root: str | Path) -> list[Finding]:
        root_path = Path(root)
        if not any((root_path / name).is_file() for name in (".env.example", ".env.sample", ".env.template")):
            return []

        documented = _example_names(root_path)
        findings: list[Finding] = []
        for name, (relative, line) in sorted(_env_names_used(root_path).items()):
            if name in documented:
                continue
            location = f"{relative}:{line}"
            findings.append(
                make_finding(
                    check=self.name,
                    rule="env-not-documented",
                    title=f"{name} is read but not listed in .env.example",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    file=relative,
                    line=line,
                    explanation=(
                        f"The code reads the environment variable {name}, but .env.example "
                        "does not list it."
                    ),
                    impact=(
                        "Anyone setting the project up from the example file misses this "
                        "variable, and the app fails or silently uses an empty value."
                    ),
                    fix_prompt=fix_prompt_for(
                        location,
                        f"add {name}= to .env.example with a safe placeholder value and a "
                        "short comment saying what it is for.",
                    ),
                )
            )
        return findings


class EnvNotIgnoredCheck:
    """Check 8: a real .env file exists and git would commit it."""

    name = "env-not-ignored"

    def run(self, root: str | Path) -> list[Finding]:
        root_path = Path(root)
        env_file = root_path / ".env"
        if not env_file.is_file():
            return []

        gitignore = root_path / ".gitignore"
        patterns: set[str] = set()
        if gitignore.is_file():
            patterns = {
                line.strip()
                for line in gitignore.read_text(encoding="utf-8", errors="replace").splitlines()
                if line.strip() and not line.strip().startswith("#")
            }

        covered = any(
            pattern in {".env", "/.env", "*.env", ".env*", "*/.env"}
            for pattern in patterns
        )
        if covered:
            return []

        return [
            make_finding(
                check=self.name,
                rule="env-not-ignored",
                title="A .env file exists but git would commit it",
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                file=".gitignore",
                line=None,
                explanation=(
                    "There is a .env file in the project and .gitignore does not exclude it, "
                    "so the next commit can publish every secret inside it."
                ),
                impact=(
                    "Once pushed, the values are in the repository history. Even deleting the "
                    "file later leaves them readable to anyone with the repo."
                ),
                fix_prompt=fix_prompt_for(
                    ".gitignore",
                    "add a .env line so the file is never committed, then check git status to "
                    "confirm it is no longer listed.",
                ),
            )
        ]


env_missing_from_example_check = EnvMissingFromExampleCheck()
env_not_ignored_check = EnvNotIgnoredCheck()
