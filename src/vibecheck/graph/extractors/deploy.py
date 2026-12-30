"""Shared Docker, deployment-host, and CI configuration extraction."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from pathlib import Path

from vibecheck.filesystem import FileIndex

_SECRET_REF = re.compile(
    r"\$\{\{\s*secrets\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}"
)
_HTTP_METHODS = re.compile(r"^\s*(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*$")


@dataclass(frozen=True, slots=True, kw_only=True)
class DockerInstruction:
    line: int
    instruction: str
    keyword: str


@dataclass(frozen=True, slots=True, kw_only=True)
class DeployConfig:
    kind: str
    file: str
    runtime_user: str | None = None
    exposed_ports: tuple[int, ...] = ()


@dataclass(frozen=True, slots=True, kw_only=True)
class GithubRule:
    file: str
    workflow: str
    triggers: tuple[str, ...] = ()
    jobs: tuple[str, ...] = ()
    secret_refs: tuple[str, ...] = ()


def docker_instructions(text: str) -> tuple[DockerInstruction, ...]:
    """Parse Dockerfile instructions while joining continued lines."""
    instructions: list[DockerInstruction] = []
    buffer: list[str] = []
    start_line = 1
    for number, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if not buffer and (not stripped or stripped.startswith("#")):
            continue
        if not buffer:
            start_line = number
        if stripped.endswith("\\"):
            buffer.append(stripped[:-1].rstrip())
            continue
        buffer.append(stripped)
        joined = " ".join(part for part in buffer if part).strip()
        if joined:
            keyword = joined.split(None, 1)[0].upper()
            instructions.append(
                DockerInstruction(
                    line=start_line,
                    instruction=joined,
                    keyword=keyword,
                )
            )
        buffer = []
    if buffer:
        joined = " ".join(buffer).strip()
        if joined:
            instructions.append(
                DockerInstruction(
                    line=start_line,
                    instruction=joined,
                    keyword=joined.split(None, 1)[0].upper(),
                )
            )
    return tuple(instructions)


def strip_docker_quoted(value: str) -> str:
    """Remove quoted segments from a Docker instruction."""
    return re.sub(r"""(["']).*?\1""", "", value)


def is_dockerfile(relative: str) -> bool:
    """Return whether *relative* names a Dockerfile."""
    name = Path(relative).name.lower()
    return (
        name.startswith("dockerfile")
        or name.endswith(".dockerfile")
        or name == "containerfile"
    )


def docker_from_image(instruction: str) -> str | None:
    """Extract the base image from a Docker ``FROM`` instruction."""
    try:
        parts = shlex.split(instruction)
    except ValueError:
        parts = instruction.split()
    for part in parts[1:]:
        if part.startswith("--") or part.upper() == "AS":
            continue
        return part
    return None


def docker_image_is_pinned(image: str) -> bool:
    """Return whether a Docker image is pinned to a tag or digest."""
    if image.lower() == "scratch" or "@sha256:" in image:
        return True
    last = image.rsplit("/", 1)[-1]
    if ":" not in last:
        return False
    return last.rsplit(":", 1)[1].lower() != "latest"


def _docker_config(file: str, text: str) -> DeployConfig:
    instructions = docker_instructions(text)
    runtime_user: str | None = None
    ports: list[int] = []
    for instruction in instructions:
        if instruction.keyword == "USER":
            parts = instruction.instruction.split(None, 1)
            if len(parts) == 2 and parts[1].strip():
                runtime_user = parts[1].strip()
        elif instruction.keyword == "EXPOSE":
            for raw in instruction.instruction.split()[1:]:
                match = re.match(r"(\d+)", raw)
                if match is not None:
                    port = int(match.group(1))
                    if port not in ports:
                        ports.append(port)
    return DeployConfig(
        kind="dockerfile",
        file=file,
        runtime_user=runtime_user,
        exposed_ports=tuple(sorted(ports)),
    )


def _kind_for_path(file: str) -> str:
    path = Path(file)
    normalized = file.replace("\\", "/")
    name = path.name.lower()
    if is_dockerfile(file):
        return "dockerfile"
    if name.startswith(("docker-compose", "compose.")) and name.endswith(
        (".yml", ".yaml")
    ):
        return "compose"
    if normalized.startswith(".github/workflows/") and name.endswith((".yml", ".yaml")):
        return "github-actions"
    if name == "vercel.json":
        return "vercel"
    if name == "netlify.toml":
        return "netlify"
    if name == "railway.json":
        return "railway"
    if name in {"fly.toml", "render.yaml", "procfile"}:
        return "other"
    return ""


def _runtime_user(text: str) -> str | None:
    runtime_user: str | None = None
    for instruction in docker_instructions(text):
        if instruction.keyword == "USER":
            parts = instruction.instruction.split(None, 1)
            if len(parts) == 2 and parts[1].strip():
                runtime_user = parts[1].strip()
    return runtime_user


def extract_deploy_configs(files: FileIndex) -> tuple[DeployConfig, ...]:
    """Extract Docker and deployment-host configuration records."""
    configs: list[DeployConfig] = []
    for source in files.all_files:
        kind = _kind_for_path(source.relative)
        if not kind:
            continue
        if kind == "dockerfile":
            configs.append(_docker_config(source.relative, source.text))
        else:
            configs.append(
                DeployConfig(
                    kind=kind,
                    file=source.relative,
                    runtime_user=_runtime_user(source.text),
                )
            )
    return tuple(
        sorted(
            configs,
            key=lambda config: (config.file, config.kind),
        )
    )


def _inline_list(raw: str) -> list[str]:
    value = raw.strip()
    if value.startswith("[") and value.endswith("]"):
        return [
            item.strip().strip("'\"")
            for item in value[1:-1].split(",")
            if item.strip()
        ]
    if value:
        return [value.strip("'\"")]
    return []


def _yaml_section_keys(lines: list[str], start: int, base_indent: int) -> list[str]:
    keys: list[str] = []
    for raw in lines[start + 1 :]:
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent <= base_indent:
            break
        if indent == base_indent + 2:
            stripped = raw.strip()
            if stripped.startswith("- "):
                key = stripped[2:].strip().strip("'\"")
            elif stripped.endswith(":"):
                key = stripped[:-1].strip().strip("'\"")
            else:
                key = stripped.split(":", 1)[0].strip("'\"")
            if key:
                keys.append(key)
    return keys


def _github_rule(file: str, text: str) -> GithubRule:
    lines = text.splitlines()
    triggers: list[str] = []
    jobs: list[str] = []
    for index, raw in enumerate(lines):
        stripped = raw.strip()
        indent = len(raw) - len(raw.lstrip(" "))
        if indent == 0 and stripped.startswith("on:"):
            raw_triggers = stripped.split(":", 1)[1].strip()
            triggers.extend(_inline_list(raw_triggers))
            if not raw_triggers:
                triggers.extend(_yaml_section_keys(lines, index, indent))
        elif indent == 0 and stripped == "jobs:":
            jobs.extend(_yaml_section_keys(lines, index, indent))
    secret_refs = sorted(set(_SECRET_REF.findall(text)))
    return GithubRule(
        file=file,
        workflow=Path(file).stem,
        triggers=tuple(sorted(set(triggers))),
        jobs=tuple(sorted(set(jobs))),
        secret_refs=tuple(secret_refs),
    )


def extract_github_rules(files: FileIndex) -> tuple[GithubRule, ...]:
    """Extract line-oriented metadata from GitHub Actions workflows."""
    rules: list[GithubRule] = []
    for source in files.all_files:
        normalized = source.relative.replace("\\", "/")
        if normalized.startswith(".github/workflows/") and source.path.suffix.lower() in {
            ".yml",
            ".yaml",
        }:
            rules.append(_github_rule(source.relative, source.text))
    return tuple(sorted(rules, key=lambda rule: rule.file))


def extract_ci_configs(files: FileIndex) -> tuple[DeployConfig, ...]:
    """Extract CI configuration records without a YAML dependency."""
    configs: list[DeployConfig] = []
    for source in files.all_files:
        normalized = source.relative.replace("\\", "/")
        name = source.path.name.lower()
        kind = ""
        if normalized.startswith(".github/workflows/") and name.endswith(
            (".yml", ".yaml")
        ):
            kind = "github-actions"
        elif name in {
            ".gitlab-ci.yml",
            ".travis.yml",
            "azure-pipelines.yml",
            "bitbucket-pipelines.yml",
            "circle.yml",
        } or normalized == ".circleci/config.yml":
            kind = "other"
        if kind:
            configs.append(DeployConfig(kind=kind, file=source.relative))
    return tuple(sorted(configs, key=lambda config: config.file))


__all__ = [
    "DeployConfig",
    "DockerInstruction",
    "GithubRule",
    "docker_from_image",
    "docker_image_is_pinned",
    "docker_instructions",
    "extract_ci_configs",
    "extract_deploy_configs",
    "extract_github_rules",
    "is_dockerfile",
    "strip_docker_quoted",
]
