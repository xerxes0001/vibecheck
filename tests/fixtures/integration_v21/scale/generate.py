"""Generate a deterministic multi-layer repository for v2.1 scale tests."""

from __future__ import annotations

import json
from pathlib import Path


def generate_scale_repo(
    root: Path,
    *,
    feature_count: int = 200,
    service_count: int = 120,
    route_count: int = 40,
) -> Path:
    """Create a compact repo with at least 500 indexed source files."""
    root.mkdir(parents=True, exist_ok=True)
    (root / "package.json").write_text(
        json.dumps(
            {
                "name": "vibecheck-scale-fixture",
                "version": "1.0.0",
                "dependencies": {"react": "18.3.1"},
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "vibecheck-scale-fixture",
                "version": "1.0.0",
                "lockfileVersion": 3,
                "packages": {},
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "requirements.txt").write_text("fastapi==0.115.0\n", encoding="utf-8")

    feature_dir = root / "src" / "features"
    client_dir = root / "src" / "lib"
    service_dir = root / "services"
    route_dir = root / "api"
    for directory in (feature_dir, client_dir, service_dir, route_dir):
        directory.mkdir(parents=True, exist_ok=True)

    for index in range(feature_count):
        client_name = f"client{index:03d}"
        feature_path = feature_dir / f"Feature{index:03d}.tsx"
        feature_path.write_text(
            f'import {{ request{index:03d} }} from "../lib/{client_name}";\n'
            f"export function Feature{index:03d}() {{\n"
            f"  return <div>{{String(request{index:03d}())}}</div>;\n"
            "}\n",
            encoding="utf-8",
        )
        client_path = client_dir / f"{client_name}.ts"
        route_index = index % max(1, route_count)
        client_path.write_text(
            f"export async function request{index:03d}() {{\n"
            f'  const response = await fetch("/api/items/{route_index}");\n'
            "  return response.json();\n"
            "}\n",
            encoding="utf-8",
        )

    for index in range(service_count):
        service_path = service_dir / f"service{index:03d}.py"
        service_path.write_text(
            f'"""Generated service module {index}."""\n\n'
            f"def handle_{index}():\n"
            f"    return {index}\n",
            encoding="utf-8",
        )

    for index in range(route_count):
        route_path = route_dir / f"route{index:03d}.py"
        service_index = index % max(1, service_count)
        route_path.write_text(
            "from fastapi import FastAPI\n\n"
            f"from services.service{service_index:03d} import handle_{service_index}\n\n"
            "app = FastAPI()\n\n"
            f'@app.get("/api/items/{index}")\n'
            f"def item_{index}():\n"
            f"    return handle_{service_index}()\n",
            encoding="utf-8",
        )
    return root


__all__ = ["generate_scale_repo"]
