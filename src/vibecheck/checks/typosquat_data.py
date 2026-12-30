"""Curated top-package names used by the offline slopsquatting detector."""

from __future__ import annotations

import re

_NAMESPACE_NORMALIZE = re.compile(r"[-_.]+")

PYPI_TOP_PACKAGES: tuple[str, ...] = (
    "aiohttp",
    "alembic",
    "anthropic",
    "beautifulsoup4",
    "black",
    "boto3",
    "celery",
    "click",
    "coverage",
    "cryptography",
    "django",
    "fastapi",
    "flask",
    "httpx",
    "hypothesis",
    "jinja2",
    "langchain",
    "lxml",
    "marshmallow",
    "moto",
    "mypy",
    "numpy",
    "openai",
    "pandas",
    "pillow",
    "psycopg",
    "psycopg2",
    "pydantic",
    "pydantic-settings",
    "pyjwt",
    "pytest",
    "pytest-asyncio",
    "pytest-cov",
    "python-dotenv",
    "pyyaml",
    "redis",
    "requests",
    "rich",
    "ruff",
    "scikit-learn",
    "scipy",
    "sentry-sdk",
    "sqlalchemy",
    "sqlmodel",
    "starlette",
    "stripe",
    "tenacity",
    "torch",
    "transformers",
    "typer",
    "urllib3",
    "uvicorn",
)

NPM_TOP_PACKAGES: tuple[str, ...] = (
    "@angular/core",
    "@aws-sdk/client-s3",
    "@playwright/test",
    "@prisma/client",
    "@stripe/stripe-js",
    "@supabase/supabase-js",
    "@tanstack/react-query",
    "@testing-library/jest-dom",
    "@testing-library/react",
    "@types/node",
    "@types/react",
    "@types/react-dom",
    "@vitejs/plugin-react",
    "autoprefixer",
    "axios",
    "clsx",
    "cors",
    "cva",
    "cypress",
    "dayjs",
    "dotenv",
    "esbuild",
    "eslint",
    "express",
    "fastify",
    "framer-motion",
    "graphql",
    "helmet",
    "immer",
    "jest",
    "jiti",
    "jsesc",
    "lodash",
    "lucide-react",
    "moment",
    "mongoose",
    "next",
    "node-fetch",
    "nodemon",
    "playwright",
    "pnpm",
    "postcss",
    "prettier",
    "prisma",
    "react",
    "react-dom",
    "react-hook-form",
    "react-router",
    "react-router-dom",
    "recharts",
    "redux",
    "rollup",
    "sass",
    "sharp",
    "socket.io",
    "tailwind-merge",
    "tailwindcss",
    "tsup",
    "tsx",
    "turbo",
    "typescript",
    "uuid",
    "vite",
    "vitest",
    "vue",
    "webpack",
    "zod",
    "zustand",
)

TOP_PACKAGES: dict[str, tuple[str, ...]] = {
    "pypi": PYPI_TOP_PACKAGES,
    "npm": NPM_TOP_PACKAGES,
}


def normalize_package_name(name: str, ecosystem: str) -> str:
    """Normalize a package name using its registry's comparison rules."""
    cleaned = name.strip().lower()
    if ecosystem == "pypi":
        return _NAMESPACE_NORMALIZE.sub("-", cleaned)
    return cleaned


def edit_distance(left: str, right: str, *, limit: int = 2) -> int:
    """Return Levenshtein distance, stopping once it is above *limit*."""
    if left == right:
        return 0
    if abs(len(left) - len(right)) > limit:
        return limit + 1
    if len(left) > len(right):
        left, right = right, left
    previous = list(range(len(left) + 1))
    for row, right_char in enumerate(right, start=1):
        current = [row]
        row_min = row
        for column, left_char in enumerate(left, start=1):
            cost = 0 if left_char == right_char else 1
            value = min(
                previous[column] + 1,
                current[column - 1] + 1,
                previous[column - 1] + cost,
            )
            current.append(value)
            row_min = min(row_min, value)
        if row_min > limit:
            return limit + 1
        previous = current
    return previous[-1]


def closest_typosquat(
    name: str, ecosystem: str, *, max_distance: int = 2
) -> str | None:
    """Return the closest curated package name within the edit limit."""
    normalized_ecosystem = ecosystem.strip().lower()
    normalized = normalize_package_name(name, normalized_ecosystem)
    choices = TOP_PACKAGES.get(normalized_ecosystem, ())
    if len(normalized) < 4:
        return None
    if normalized in choices:
        return None
    best: tuple[int, str] | None = None
    for candidate in choices:
        if normalized.startswith("@") != candidate.startswith("@"):
            continue
        if normalized == candidate:
            continue
        limit = max_distance
        if min(len(normalized), len(candidate)) <= 4:
            limit = min(limit, 1)
        if limit < 1:
            continue
        distance = edit_distance(normalized, candidate, limit=limit)
        if 1 <= distance <= limit:
            item = (distance, candidate)
            if best is None or item < best:
                best = item
    return best[1] if best is not None else None


__all__ = [
    "NPM_TOP_PACKAGES",
    "PYPI_TOP_PACKAGES",
    "TOP_PACKAGES",
    "closest_typosquat",
    "edit_distance",
    "normalize_package_name",
]
