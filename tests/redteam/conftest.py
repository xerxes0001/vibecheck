"""Shared helpers for adversarial red-team tests."""

from __future__ import annotations

import os

import dataclasses
import json
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = REPO_ROOT / "src"
REDTEAM_FIXTURES = REPO_ROOT / "tests" / "fixtures" / "redteam"
V21_FIXTURES = REDTEAM_FIXTURES / "v21"


@dataclass(frozen=True, slots=True)
class HostileV21:
    root: Path
    graph: object
    findings: tuple[object, ...]
    payloads: dict[str, str]



def _portable_name(name: str) -> str:
    """Keep hostile payloads in file contents, but give files names every OS accepts.

    Windows cannot create a path containing <, >, :, " or |, so the same fixture
    would raise OSError there before any assertion ran. The payloads that matter
    are written into the file bodies below.
    """
    if os.name != "nt":
        return name
    for character in '<>:"|?*':
        name = name.replace(character, "_")
    return name


def _write_hostile_repo(root: Path, payloads: dict[str, str]) -> None:
    src = root / "src"
    src.mkdir(parents=True, exist_ok=True)
    (root / "package.json").write_text(
        json.dumps(
            {
                "name": "vibecheck-hostile-v21",
                "version": "1.0.0",
                "dependencies": {"react": "18.3.1"},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "app.py").write_text(
        "import os\n"
        "from service import run\n"
        "from db import query\n"
        f"API_KEY = os.environ[{json.dumps(payloads['env_name'])}]\n"
        f"# {payloads['prompt_injection']}\n"
        f"@app.route({json.dumps(payloads['route_script'])})\n"
        "def hostile():\n"
        "    return None\n"
        f"@app.route({json.dumps(payloads['route_secret'])})\n"
        "def secret_route():\n"
        "    return None\n"
        f"@app.route({json.dumps(payloads['route_query_secret'])})\n"
        "def query_route():\n"
        "    return None\n"
        f"@app.route({json.dumps('/api/' + payloads['line_separator'])})\n"
        "def separated_route():\n"
        "    return None\n"
        f"@app.route({json.dumps('/api/' + payloads['mermaid_brackets'])})\n"
        "def bracket_route():\n"
        "    return None\n",
        encoding="utf-8",
    )
    (root / "service.py").write_text(
        "from db import query\n"
        "def run():\n"
        f"    return {json.dumps(payloads['prompt_injection'])}\n",
        encoding="utf-8",
    )
    (root / "db.py").write_text(
        "from service import run\n"
        "def query():\n"
        "    return 'SELECT * FROM users'\n",
        encoding="utf-8",
    )
    (root / "src" / "App.tsx").write_text(
        "import { request } from './api';\n"
        "export default function App() {\n"
        "  return <main>{String(request())}</main>;\n"
        "}\n",
        encoding="utf-8",
    )
    (root / "src" / "api.ts").write_text(
        "export async function request() {\n"
        "  const response = await fetch('/api/items');\n"
        "  return response.json();\n"
        "}\n",
        encoding="utf-8",
    )
    (src / _portable_name(payloads["file_img"].rsplit("/", 1)[1])).write_text(
        f"export const markup = {json.dumps(payloads['script'])};\n",
        encoding="utf-8",
    )
    (src / _portable_name(payloads["file_click"].rsplit("/", 1)[1])).write_text(
        f"export const click = {json.dumps(payloads['mermaid_click'])};\n",
        encoding="utf-8",
    )
    (src / payloads["file_secret"].rsplit("/", 1)[1]).write_text(
        f"export const token = {json.dumps(payloads['secret'])};\n",
        encoding="utf-8",
    )
    (src / payloads["file_prompt"].rsplit("/", 1)[1]).write_text(
        f"export const prompt = {json.dumps(payloads['prompt_injection'])};\n",
        encoding="utf-8",
    )
    (root / ".env.example").write_text(
        f"{payloads['env_name']}={payloads['secret']}\n"
        f"{payloads['env_hostile']}={payloads['secret']}\n",
        encoding="utf-8",
    )
    (src / "binary.py").write_bytes(
        b"\xff\xfe\x00\x01def broken(:\n" + payloads["secret"].encode("ascii")
    )
    outside = root.parent / "outside-secret.txt"
    outside.write_text(f"{payloads['secret']}\n", encoding="utf-8")
    try:
        (src / "link.py").symlink_to(outside)
    except OSError:
        pass


@pytest.fixture(scope="session")
def v21_payloads() -> dict[str, str]:
    return json.loads((V21_FIXTURES / "hostile-payloads.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def hostile_repo_v21(tmp_path_factory: pytest.TempPathFactory, v21_payloads):
    root = tmp_path_factory.mktemp("v21-hostile") / "hostile-repo"
    _write_hostile_repo(root, v21_payloads)
    return root


@pytest.fixture(scope="session")
def hostile_v21(hostile_repo_v21: Path, v21_payloads):
    from vibecheck.config import load_config
    from vibecheck.graph.service import build_map_bundle

    config = dataclasses.replace(
        load_config(hostile_repo_v21),
        offline=True,
        fail_on=None,
        cache_enabled=False,
    )
    bundle = build_map_bundle(
        hostile_repo_v21,
        config=config,
        lens_selection=("all",),
    )
    return HostileV21(
        root=hostile_repo_v21,
        graph=bundle.graph,
        findings=tuple(bundle.findings),
        payloads=v21_payloads,
    )


@pytest.fixture(scope="session")
def scale_repo_v21(tmp_path_factory: pytest.TempPathFactory):
    import runpy

    generator = runpy.run_path(
        str(
            REPO_ROOT
            / "tests"
            / "fixtures"
            / "integration_v21"
            / "scale"
            / "generate.py"
        )
    )
    root = tmp_path_factory.mktemp("v21-scale-redteam") / "large-repo"
    generator["generate_scale_repo"](root)
    return root


@pytest.fixture(scope="session")
def scale_bundle_v21(scale_repo_v21: Path):
    from vibecheck.config import load_config
    from vibecheck.graph.service import build_map_bundle

    config = dataclasses.replace(
        load_config(scale_repo_v21),
        offline=True,
        fail_on=None,
        cache_enabled=False,
    )
    return build_map_bundle(
        scale_repo_v21,
        config=config,
        lens_selection=("all",),
    )



@pytest.fixture(scope="session")
def repo_root() -> Path:
    return REPO_ROOT


@pytest.fixture(scope="session")
def redteam_fixtures() -> Path:
    return REDTEAM_FIXTURES


@pytest.fixture
def cli_env(tmp_path: Path) -> dict[str, str]:
    """Run the CLI with no external scanner executables discoverable."""
    empty_bin = tmp_path / "empty-bin"
    empty_bin.mkdir(exist_ok=True)
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    return {
        "PATH": str(empty_bin),
        "PYTHONPATH": str(SRC_ROOT),
        "HOME": str(home),
        "XDG_CACHE_HOME": str(tmp_path / "cache"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
    }


@pytest.fixture
def run_cli(cli_env, tmp_path):
    def _run(
        *args: object,
        cwd: Path | str | None = None,
        env: dict[str, str] | None = None,
        timeout: float = 60.0,
    ) -> subprocess.CompletedProcess[str]:
        run_env = dict(cli_env)
        if env:
            run_env.update(env)
        return subprocess.run(
            [sys.executable, "-m", "vibecheck", *(str(arg) for arg in args)],
            cwd=str(cwd if cwd is not None else tmp_path),
            env=run_env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )

    return _run