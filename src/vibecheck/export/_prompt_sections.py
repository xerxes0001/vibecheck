"""Prompt-bundle classification, sanitization, and section helpers."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable

from vibecheck.models import Finding, ScanReport, Severity, normalize_relative_path
from vibecheck.redaction import redact_text

_MANIFEST_NAMES = frozenset(
    {
        "package.json",
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "pnpm-workspace.yaml",
        "bun.lock",
        "bun.lockb",
        "requirements.txt",
        "requirements-dev.txt",
        "requirements-test.txt",
        "pipfile",
        "pipfile.lock",
        "poetry.lock",
        "pyproject.toml",
        "uv.lock",
        "cargo.toml",
        "cargo.lock",
        "go.mod",
        "go.sum",
        "composer.json",
        "composer.lock",
        "gemfile",
        "gemfile.lock",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "mix.exs",
        "mix.lock",
    }
)
_MANIFEST_SUFFIXES = (".lock", ".lockb")
_CONFIG_NAMES = frozenset(
    {
        "dockerfile",
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
        ".gitignore",
        ".dockerignore",
        ".editorconfig",
        ".env",
        ".env.example",
        ".env.local",
        ".env.production",
        ".npmrc",
        ".nvmrc",
        ".babelrc",
        ".babelrc.json",
        ".eslintrc",
        ".prettierrc",
        ".stylelintrc",
        "tsconfig.json",
        "jsconfig.json",
        "firebase.json",
        "firestore.rules",
        "storage.rules",
        "vibecheck.toml",
    }
)
_CONFIG_PREFIXES = (
    "dockerfile",
    "docker-compose",
    ".env",
    ".eslintrc",
    ".prettierrc",
    ".stylelintrc",
    ".babelrc",
    "eslint.config.",
    "prettier.config.",
    "stylelint.config.",
    "babel.config.",
    "jest.config.",
    "vitest.config.",
    "next.config.",
    "vite.config.",
    "webpack.config.",
    "rollup.config.",
    "tailwind.config.",
    "postcss.config.",
)
_CONFIG_SUFFIXES = (
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".yaml",
    ".yml",
    ".rules",
    ".env",
)
_BACKEND_PARTS = frozenset(
    {
        "backend",
        "server",
        "api",
        "routes",
        "controllers",
        "handlers",
        "database",
        "db",
        "migrations",
    }
)
_FRONTEND_PARTS = frozenset(
    {
        "frontend",
        "client",
        "web",
        "components",
        "pages",
        "views",
        "ui",
        "hooks",
        "styles",
        "public",
        "static",
    }
)
_FRONTEND_SUFFIXES = (
    ".jsx",
    ".tsx",
    ".vue",
    ".svelte",
    ".css",
    ".scss",
    ".sass",
    ".less",
    ".html",
)
_TEST_PARTS = frozenset({"tests", "test", "__tests__", "spec", "specs"})

_SEVERITY_SORT = {Severity.FIX_NOW: 0, Severity.FIX_SOON: 1}
_BACKTICK_RUN = re.compile(r"`+")


def _sanitize_inline(text: str) -> str:
    """Redact and flatten text used outside fenced data blocks."""
    redacted = redact_text(text or "")
    cleaned = redacted.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    return "".join(
        " "
        if unicodedata.category(ch) in {"Cc", "Cf", "Cs", "Zl", "Zp"}
        else ch
        for ch in cleaned
    ).strip()


def _sanitize_block(text: str) -> str:
    """Redact and escape control characters inside an untrusted code block."""
    normalized = redact_text(text or "").replace("\r\n", "\n").replace("\r", "\n")
    output: list[str] = []
    for ch in normalized:
        code = ord(ch)
        if ch == "\n":
            output.append(ch)
        elif ch == "\t":
            output.append("    ")
        elif ch in {"\u2028", "\u2029"}:
            output.append(f"\\u{code:04x}")
        elif unicodedata.category(ch) in {"Cc", "Cf", "Cs"}:
            if code <= 0xFF:
                output.append(f"\\x{code:02x}")
            elif code <= 0xFFFF:
                output.append(f"\\u{code:04x}")
            else:
                output.append(f"\\U{code:08x}")
        else:
            output.append(ch)
    return "".join(output)


def _max_backtick_run(text: str) -> int:
    return max((len(match.group(0)) for match in _BACKTICK_RUN.finditer(text)), default=0)


def _is_next_api_route(parts: list[str]) -> bool:
    return any(
        parts[index] in {"pages", "app"} and parts[index + 1] == "api"
        for index in range(len(parts) - 1)
    )


def _layer_for(path: str) -> int:
    normalized = (normalize_relative_path(path) or "<project>").lower()
    parts = [part for part in normalized.split("/") if part]
    name = parts[-1] if parts else normalized
    part_set = set(parts)

    if (
        part_set & _TEST_PARTS
        or name.startswith("test_")
        or name.endswith("_test.py")
        or ".test." in name
        or ".spec." in name
    ):
        return 4
    if (
        name in _MANIFEST_NAMES
        or name.startswith("requirements")
        or name in {"requirements"}
        or name.endswith(_MANIFEST_SUFFIXES)
    ):
        return 0
    if (
        name in _CONFIG_NAMES
        or name.startswith(_CONFIG_PREFIXES)
        or ".config." in name
        or name.endswith(_CONFIG_SUFFIXES)
    ):
        return 1
    if _is_next_api_route(parts):
        return 2
    if part_set & _BACKEND_PARTS and not part_set & _FRONTEND_PARTS:
        return 2
    if part_set & _FRONTEND_PARTS or name.endswith(_FRONTEND_SUFFIXES):
        return 3
    return 2


def _line_label(finding: Finding) -> str:
    if finding.line is None:
        return "unknown"
    if finding.end_line is not None and finding.end_line > finding.line:
        return f"{finding.line}-{finding.end_line}"
    return str(finding.line)


def _target_label(path: str, finding: Finding) -> str:
    if finding.line is None:
        return path
    if finding.end_line is not None and finding.end_line > finding.line:
        return f"{path}:{finding.line}-{finding.end_line}"
    return f"{path}:{finding.line}"


def _impact_text(finding: Finding) -> str:
    parts = [
        _sanitize_inline(finding.plain_explanation),
        _sanitize_inline(finding.what_could_happen),
    ]
    return " ".join(part for part in parts if part) or "No additional impact was recorded."


def _actionable_findings(report: ScanReport) -> list[tuple[str, Finding]]:
    grouped: list[tuple[str, Finding]] = []
    for finding in report.findings:
        if finding.severity not in _SEVERITY_SORT:
            continue
        path = normalize_relative_path(finding.file) or "<project>"
        grouped.append((path, finding))
    grouped.sort(
        key=lambda item: (
            _layer_for(item[0]),
            item[0],
            _SEVERITY_SORT[item[1].severity],
            item[1].line is None,
            item[1].line or 0,
            item[1].canonical_rule_id,
            item[1].fingerprint,
        )
    )
    return grouped


def _group_by_file(items: Iterable[tuple[str, Finding]]) -> list[tuple[str, list[Finding]]]:
    grouped: dict[str, list[Finding]] = {}
    order: list[str] = []
    for path, finding in items:
        if path not in grouped:
            grouped[path] = []
            order.append(path)
        grouped[path].append(finding)
    return [(path, grouped[path]) for path in order]


def _render_data_block(content: str, fence: str) -> list[str]:
    return [f"{fence}text", content, fence, ""]


def _finding_data(finding: Finding, path: str) -> str:
    return "\n".join(
        (
            f"rule: {_sanitize_inline(finding.canonical_rule_id)}",
            f"title: {_sanitize_inline(finding.title)}",
            f"target: {_sanitize_inline(_target_label(path, finding))}",
            f"lines: {_line_label(finding)}",
            f"impact: {_impact_text(finding)}",
            f"fix_prompt: {_sanitize_inline(finding.fix_prompt) or 'Fix the root cause.'}",
        )
    )

