"""Dockerfile parsing helpers."""

from __future__ import annotations

import re
import shlex

from vibecheck.checks._deploy_hosting import _SECRET_NAME
from vibecheck.graph.extractors.deploy import (
    docker_from_image,
    docker_image_is_pinned,
    docker_instructions,
    is_dockerfile,
    strip_docker_quoted,
)


def _docker_instructions(text: str) -> list[tuple[int, str]]:
    return [
        (item.line, item.instruction) for item in docker_instructions(text)
    ]


def _strip_docker_quoted(value: str) -> str:
    return strip_docker_quoted(value)


def _is_dockerfile(relative: str) -> bool:
    return is_dockerfile(relative)


def _docker_from_image(instruction: str) -> str | None:
    return docker_from_image(instruction)


def _docker_image_is_pinned(image: str) -> bool:
    return docker_image_is_pinned(image)


def _docker_secret_name(instruction: str) -> str | None:
    match = re.match(r"^(ARG|ENV)\s+(.*)$", instruction, re.IGNORECASE)
    if match is None:
        return None
    rest = match.group(2)
    try:
        tokens = shlex.split(rest)
    except ValueError:
        tokens = rest.split()
    for token in tokens:
        name = token.split("=", 1)[0].strip()
        if _SECRET_NAME.search(name):
            return name
    return None
