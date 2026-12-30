"""Dockerfile and dangerous AI-agent glue checks."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from vibecheck.checks._deploy_ci import (
    _has_path_containment,
    _is_shell_call,
    _is_sql_sink,
    _taint_state,
    _taints,
)
from vibecheck.checks._deploy_docker import (
    _docker_from_image,
    _docker_image_is_pinned,
    _docker_instructions,
    _docker_secret_name,
    _is_dockerfile,
    _strip_docker_quoted,
)
from vibecheck.checks._deploy_hosting import (
    _JS_REQUEST_INTERPOLATION,
    _JS_SUFFIXES,
    _SQL_KEYWORD,
    _deduplicate,
    _line_text,
    _tokens_reference_request,
)
from vibecheck.checks._js_lexer import iter_tokens
from vibecheck.checks.base import CheckContext, fix_prompt_for, make_finding
from vibecheck.filesystem import SourceFile
from vibecheck.graph.extractors.js_lexer import matching_index
from vibecheck.graph.extractors.python import dotted_name, parse_python
from vibecheck.models import (
    Confidence,
    Finding,
    FindingCategory,
    Severity,
)
from vibecheck.redaction import redact_text
from vibecheck.rules import get_rule


class DeployConfigCheck:
    """Find unsafe container settings and tainted command or query sinks."""

    name = "deploy-config-risks"
    version = "2"
    rule_ids = (
        "vibecheck.deploy.non-root-container",
        "vibecheck.deploy.secret-in-build-arg",
        "vibecheck.deploy.chmod-777",
        "vibecheck.deploy.unpinned-base-image",
        "vibecheck.deploy.shell-injection",
        "vibecheck.deploy.sql-injection",
        "vibecheck.deploy.path-traversal",
    )

    def run(self, target: CheckContext | str | Path) -> list[Finding]:
        context = target
        if not isinstance(context, CheckContext):
            from vibecheck.checks import build_check_context

            context = build_check_context(Path(target))
        findings: list[Finding] = []
        for source in context.files.iter_text(()):
            if _is_dockerfile(source.relative):
                findings.extend(self._scan_dockerfile(source.relative, source.text))
            elif source.path.suffix.lower() == ".py":
                findings.extend(self._scan_python(source))
            elif source.path.suffix.lower() in _JS_SUFFIXES:
                findings.extend(self._scan_javascript(source.relative, source.text))
        findings.sort(key=lambda finding: (finding.file or "", finding.line or 0, finding.canonical_rule_id))
        return _deduplicate(findings)

    def _scan_dockerfile(self, relative: str, text: str) -> list[Finding]:
        instructions = _docker_instructions(text)
        from_indices = [index for index, (_line, instruction) in enumerate(instructions) if instruction.upper().startswith("FROM ")]
        if not from_indices:
            return []
        final_start = from_indices[-1]
        findings: list[Finding] = []

        for index, (line, instruction) in enumerate(instructions):
            secret_name = _docker_secret_name(instruction)
            if secret_name is not None:
                keyword = instruction.split(None, 1)[0].upper()
                findings.append(
                    self._finding(
                        relative,
                        line,
                        "secret-in-build-arg",
                        "Secret passed through Docker ENV or ARG",
                        Severity.FIX_NOW,
                        Confidence.HIGH,
                        FindingCategory.SECRETS,
                        f"{keyword} {secret_name}=<redacted>",
                        f"{keyword.lower()}:{secret_name}",
                        "The Dockerfile puts a secret into an environment variable or build argument.",
                        "Build history and image metadata keep the value, so anyone who can pull or inspect the image can read it.",
                        "Pass secrets at runtime from a secret manager instead of Docker ENV or ARG.",
                    )
                )
            if instruction.upper().startswith("RUN "):
                command = _strip_docker_quoted(instruction[4:])
                if re.search(r"\bchmod\s+(?:-[^\s]+\s+)*777\b", command):
                    findings.append(
                        self._finding(
                            relative,
                            line,
                            "chmod-777",
                            "Container build makes a path world-writable",
                            Severity.FIX_SOON,
                            Confidence.HIGH,
                            FindingCategory.QUALITY,
                            instruction,
                            f"chmod777:{line}",
                            "The build runs chmod 777, which lets every user change the target path.",
                            "A compromised process can replace scripts or files that the container later executes.",
                            "Use the narrowest permissions the app needs, such as 755 for directories and 644 for files.",
                        )
                    )

        final_line, final_instruction = instructions[final_start]
        image = _docker_from_image(final_instruction)
        if image is not None and not _docker_image_is_pinned(image):
            findings.append(
                self._finding(
                    relative,
                    final_line,
                    "unpinned-base-image",
                    "Production base image is not pinned",
                    Severity.FIX_SOON,
                    Confidence.MEDIUM,
                    FindingCategory.QUALITY,
                    final_instruction,
                    f"base:{image}",
                    "The final container stage uses an unpinned tag such as latest.",
                    "The image can change between builds, so code that passed review can run something different tomorrow.",
                    "Pin the final base image to a specific version or digest.",
                )
            )

        final_instructions = instructions[final_start:]
        user_instruction = next(
            (
                instruction
                for _line, instruction in final_instructions
                if instruction.upper().startswith("USER ")
            ),
            None,
        )
        final_non_root = False
        if user_instruction is not None:
            user_value = user_instruction.split(None, 1)[1].strip().lower()
            final_non_root = user_value not in {"root", "0", "0:0", "root:root"}
        if image is not None and image.lower() != "scratch" and not final_non_root:
            findings.append(
                self._finding(
                    relative,
                    final_line,
                    "non-root-container",
                    "Final container stage does not switch to a non-root user",
                    Severity.FIX_SOON,
                    Confidence.HIGH,
                    FindingCategory.QUALITY,
                    "no non-root USER in the final Docker stage",
                    f"container-user:{final_line}",
                    "The final Docker stage never sets a non-root USER.",
                    "A bug in the app can give an attacker root access inside the container.",
                    "Add a non-root USER instruction to the final stage of the Dockerfile.",
                )
            )
        return findings

    def _scan_python(self, source: SourceFile) -> list[Finding]:
        relative = source.relative
        text = source.text
        tree = parse_python(source)
        if tree is None:
            return []
        findings: list[Finding] = []
        lines = text.splitlines()
        for function in ast.walk(tree):
            if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            tainted, sql_tainted = _taint_state(function)
            path_guard = _has_path_containment(function)
            for node in ast.walk(function):
                if isinstance(node, ast.Call):
                    if _is_shell_call(node, tainted):
                        findings.append(
                            self._finding(
                                relative,
                                node.lineno,
                                "shell-injection",
                                "Untrusted input reaches a shell command",
                                Severity.FIX_NOW,
                                Confidence.HIGH,
                                FindingCategory.QUALITY,
                                _line_text(lines, node.lineno),
                                f"shell:{node.lineno}",
                                "Request data is passed to a command that runs through a shell.",
                                "A visitor can inject shell operators and run their own commands on the server.",
                                "Call the program with an argument list, shell disabled, and validate its arguments.",
                            )
                        )
                    if _is_sql_sink(node, tainted, sql_tainted):
                        findings.append(
                            self._finding(
                                relative,
                                node.lineno,
                                "sql-injection",
                                "Untrusted input is interpolated into a SQL query",
                                Severity.FIX_NOW,
                                Confidence.HIGH,
                                FindingCategory.QUALITY,
                                _line_text(lines, node.lineno),
                                f"sql:{node.lineno}",
                                "A database query is built by formatting request data into SQL text.",
                                "A crafted value can change the query and read, alter, or delete records.",
                                "Use a parameterized query and pass values separately from the SQL text.",
                            )
                        )
                    if (
                        not path_guard
                        and dotted_name(node.func).lower().endswith("os.path.join")
                        and any(_taints(argument, tainted) for argument in node.args)
                    ):
                        findings.append(
                            self._finding(
                                relative,
                                node.lineno,
                                "path-traversal",
                                "Untrusted input is joined into a file path",
                                Severity.FIX_NOW,
                                Confidence.MEDIUM,
                                FindingCategory.QUALITY,
                                _line_text(lines, node.lineno),
                                f"path:{node.lineno}",
                                "A request value is joined into a filesystem path without a containment check.",
                                "A value such as ../../etc/passwd can read or overwrite files outside the intended directory.",
                                "Resolve the path and verify it stays inside the allowed base directory before use.",
                            )
                        )
                if (
                    not path_guard
                    and isinstance(node, ast.BinOp)
                    and isinstance(node.op, ast.Div)
                    and (
                        _taints(node.right, tainted)
                        or _taints(node.left, tainted)
                    )
                    and isinstance(node.left, ast.Call)
                    and dotted_name(node.left.func).endswith(("Path", "PurePath"))
                ):
                    findings.append(
                        self._finding(
                            relative,
                            node.lineno,
                            "path-traversal",
                            "Untrusted input is joined into a file path",
                            Severity.FIX_NOW,
                            Confidence.MEDIUM,
                            FindingCategory.QUALITY,
                            _line_text(lines, node.lineno),
                            f"path:{node.lineno}",
                            "A request value is added to a filesystem path without a containment check.",
                            "A value such as ../../etc/passwd can read or overwrite files outside the intended directory.",
                            "Resolve the path and verify it stays inside the intended base directory before use.",
                        )
                    )
        return findings

    def _scan_javascript(self, relative: str, text: str) -> list[Finding]:
        tokens = list(iter_tokens(text))
        findings: list[Finding] = []
        lines = text.splitlines()
        for index, token in enumerate(tokens):
            if (
                token.kind == "identifier"
                and token.value in {"exec", "execSync"}
                and index + 1 < len(tokens)
                and tokens[index + 1].value == "("
            ):
                close = matching_index(tokens, index + 1, "(", ")")
                if close is not None and _tokens_reference_request(
                    tokens[index + 2 : close]
                ):
                    findings.append(
                        self._finding(
                            relative,
                            token.line,
                            "shell-injection",
                            "Request data is passed to a shell command",
                            Severity.FIX_NOW,
                            Confidence.HIGH,
                            FindingCategory.QUALITY,
                            _line_text(lines, token.line),
                            f"js-shell:{token.line}",
                            "A JavaScript shell command is built from request data.",
                            "A visitor can add shell syntax and run their own commands on the server.",
                            "Use an argument-list process API such as execFile with shell disabled and validate the arguments.",
                        )
                    )
            if (
                token.kind == "string"
                and token.start < len(text)
                and text[token.start] == "`"
                and _SQL_KEYWORD.search(token.value)
                and _JS_REQUEST_INTERPOLATION.search(text[token.start : token.end])
            ):
                findings.append(
                    self._finding(
                        relative,
                        token.line,
                        "sql-injection",
                        "Request data is interpolated into a SQL template",
                        Severity.FIX_NOW,
                        Confidence.HIGH,
                        FindingCategory.QUALITY,
                        _line_text(lines, token.line),
                        f"js-sql:{token.line}",
                        "A SQL template string inserts request data directly into the query.",
                        "A crafted value can change the SQL statement and expose or destroy data.",
                        "Use placeholders and pass request values as separate query parameters.",
                    )
                )
            if (
                token.kind == "identifier"
                and token.value in {"join", "resolve"}
                and index > 0
                and tokens[index - 1].value == "."
                and index + 1 < len(tokens)
                and tokens[index + 1].value == "("
            ):
                close = matching_index(tokens, index + 1, "(", ")")
                if close is not None and _tokens_reference_request(
                    tokens[index + 2 : close]
                ):
                    findings.append(
                        self._finding(
                            relative,
                            token.line,
                            "path-traversal",
                            "Request data is joined into a filesystem path",
                            Severity.FIX_NOW,
                            Confidence.MEDIUM,
                            FindingCategory.QUALITY,
                            _line_text(lines, token.line),
                            f"js-path:{token.line}",
                            "A path join includes a request value without checking the final folder.",
                            "A crafted ../../ value can read or overwrite files outside the intended directory.",
                            "Resolve the result and verify it remains inside the allowed base directory.",
                        )
                    )
        return findings

    def _finding(self, relative: str, line: int, rule: str, title: str, severity: Severity, confidence: Confidence, category: FindingCategory, snippet: str, symbol: str, explanation: str, impact: str, remediation: str) -> Finding:
        return make_finding(
            check=self.name,
            rule=rule,
            canonical_rule_id=f"vibecheck.deploy.{rule}",
            title=title,
            severity=severity,
            confidence=confidence,
            category=category,
            file=relative,
            line=line,
            snippet=redact_text(snippet)[:400],
            symbol=symbol,
            explanation=explanation,
            impact=impact,
            fix_prompt=fix_prompt_for(f"{relative}:{line}", remediation),
        )


deploy_config_check = DeployConfigCheck()
CHECKS = (deploy_config_check,)
RULE_METADATA = (
    get_rule("vibecheck.deploy.non-root-container"),
    get_rule("vibecheck.deploy.secret-in-build-arg"),
    get_rule("vibecheck.deploy.chmod-777"),
    get_rule("vibecheck.deploy.unpinned-base-image"),
    get_rule("vibecheck.deploy.shell-injection"),
    get_rule("vibecheck.deploy.sql-injection"),
    get_rule("vibecheck.deploy.path-traversal"),
)

__all__ = [
    "CHECKS",
    "RULE_METADATA",
    "DeployConfigCheck",
    "deploy_config_check",
]

