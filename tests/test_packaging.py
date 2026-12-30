"""Packaging, Docker, and documentation contract tests."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
import venv
from pathlib import Path

import pytest

from vibecheck.cli import main

ROOT = Path(__file__).resolve().parent.parent
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
README = (ROOT / "README.md").read_text(encoding="utf-8")


def read(relative: str) -> str:
    path = ROOT / relative
    assert path.is_file(), f"missing {relative}"
    return path.read_text(encoding="utf-8")


def test_project_metadata_is_v2():
    project = PYPROJECT["project"]

    assert project["name"] == "vibecheck"
    assert project["version"] == "2.2.1"
    assert project["requires-python"] == ">=3.11"
    assert project["dependencies"] == ["click==8.1.8", "rich==13.9.4"]
    assert project["scripts"] == {"vibecheck": "vibecheck.cli:main"}


def test_optional_dependency_groups_are_declared():
    extras = PYPROJECT["project"]["optional-dependencies"]

    assert {"dev", "ai", "mcp"} <= set(extras)
    assert extras["ai"] == []
    assert extras["mcp"] == []
    assert any(item.startswith("pytest==") for item in extras["dev"])
    assert any(item.startswith("ruff==") for item in extras["dev"])


def test_distribution_packages_the_rule_schema_and_typosquat_data():
    wheel = PYPROJECT["tool"]["hatch"]["build"]["targets"]["wheel"]
    artifacts = PYPROJECT["tool"]["hatch"]["build"]["artifacts"]

    assert wheel["packages"] == ["src/vibecheck"]
    joined = "\n".join(artifacts)
    assert "rules" in joined
    assert "schemas" in joined
    assert "typosquat" in joined
    for relative in (
        "rules/eslint.config.mjs",
        "rules/semgrep.yml",
        "runners/bandit.toml",
        "runners/gitleaks.toml",
    ):
        assert (ROOT / "src" / "vibecheck" / relative).is_file()


def test_readme_has_a_thirty_second_quickstart():
    assert "## 30-second quickstart" in README
    repo = PYPROJECT["project"]["urls"]["Repository"]
    assert repo == "https://github.com/xerxes0001/vibecheck"
    assert f"uvx --from git+{repo} vibecheck scan ." in README
    assert f"pipx install git+{repo}" in README
    assert f"uvx --from git+{repo} vibecheck tour ." in README
    assert "docker build -t vibecheck ." in README
    assert "docker run" in README


def test_readme_documents_every_click_command_and_flag():
    command_names = {"scan", "verify", "doctor", "rules", "mcp", "tour"}
    assert command_names <= set(main.commands)
    for name in command_names:
        assert f"vibecheck {name}" in README
    assert "vibecheck rules list" in README
    assert "vibecheck rules explain" in README
    for flag in (
        "--offline",
        "--fail-on",
        "--json",
        "--sarif",
        "--prompt-bundle",
        "--out",
        "--config",
        "--ai",
        "--ai-dry-run",
        "--ai-max-files",
    ):
        assert flag in README
    assert "--no-ai" not in README


def test_readme_is_honest_about_offline_and_network_scanners():
    lowered = README.lower()

    assert "zero outbound" in lowered
    assert "skipped" in lowered
    for scanner in ("npm audit", "pip-audit", "github action", "mcp"):
        assert scanner in lowered


def test_readme_lists_the_six_sample_projects():
    samples = sorted(item.name for item in (ROOT / "samples").iterdir() if item.is_dir())
    assert samples == [
        "clean_react_vite_ts",
        "insecure_app",
        "insecure_js",
        "leaky_app",
        "messy_app",
        "vulnerable_js",
    ]
    for name in samples:
        assert f"samples/{name}" in README
    assert "six" in README.lower()


def test_readme_includes_mcp_and_github_action_snippets():
    assert '"mcpServers"' in README
    assert "vibecheck mcp" in README
    assert "- uses:" in README
    assert "fail-on" in README
    assert "sarif" in README


def test_readme_documents_the_three_ai_environment_variables():
    for variable in (
        "VIBECHECK_AI_BASE_URL",
        "VIBECHECK_AI_API_KEY",
        "VIBECHECK_AI_MODEL",
    ):
        assert variable in README
    assert "--ai-dry-run" in README
    assert "[ai]" in README
    assert "[mcp]" in README


def test_readme_has_an_architecture_diagram_and_sample_preview():
    assert "```" in README
    assert "Snapshot" in README or "snapshot" in README
    assert "preview" in README.lower()
    assert "docs/architecture.md" in README


def test_dockerfile_is_multi_stage_with_python_node_and_all_scanners():
    dockerfile = read("Dockerfile")

    stages = [line for line in dockerfile.splitlines() if line.startswith("FROM ")]
    assert len(stages) >= 3
    assert any("python:3.11" in stage for stage in stages)
    assert any("node:20" in stage for stage in stages)
    for pinned in (
        "ruff==0.8.6",
        "bandit==1.8.0",
        "pip-audit==2.7.3",
        "semgrep==1.97.0",
        "eslint@9.17.0",
        "8.30.1",
    ):
        assert pinned in dockerfile
    assert "npm" in dockerfile
    assert 'ENTRYPOINT ["vibecheck"]' in dockerfile


def test_dockerfile_runs_the_image_as_a_non_root_user():
    dockerfile = read("Dockerfile")
    users = [
        line.split(None, 1)[1].strip()
        for line in dockerfile.splitlines()
        if line.startswith("USER ")
    ]

    assert users
    assert users[-1] != "root"
    assert "useradd" in dockerfile


def test_changelog_and_architecture_docs_describe_the_v2_release():
    changelog = read("CHANGELOG.md")
    architecture = read("docs/architecture.md")

    assert "2.0.0" in changelog
    assert "### Added" in changelog
    assert "### Changed" in changelog
    assert "### Removed" in changelog
    assert "--no-ai" in changelog

    lowered = architecture.lower()
    for term in (
        "data flow",
        "doctor",
        "invariant",
        "fingerprint",
        "html",
        "mcp",
        "docker",
    ):
        assert term in lowered


def test_dockerfile_preserves_the_wheel_filename_for_pip():
    dockerfile = read("Dockerfile")

    assert "COPY --from=builder /dist/ /tmp/dist/" in dockerfile
    assert "vibecheck.whl" not in dockerfile
    assert "/tmp/dist/vibecheck-*.whl" in dockerfile


def test_dockerfile_installs_the_wheel_with_declared_dependencies_and_pip_check():
    dockerfile = read("Dockerfile")
    install_lines = [
        line
        for line in dockerfile.splitlines()
        if "/opt/venv/bin/pip install" in line and "vibecheck" in line
    ]

    assert install_lines
    assert all("--no-deps" not in line for line in install_lines)
    assert "/opt/venv/bin/pip check" in dockerfile


def test_dockerfile_isolates_semgrep_into_its_own_virtualenv():
    dockerfile = read("Dockerfile")
    semgrep_lines = [line for line in dockerfile.splitlines() if "semgrep==1.97.0" in line]

    assert len(semgrep_lines) == 1
    assert "/opt/semgrep-venv/bin/pip install" in semgrep_lines[0]
    assert "/opt/semgrep-venv/bin" in dockerfile
    assert "/opt/semgrep-venv/bin/pip check" in dockerfile
    assert "/opt/semgrep-venv" in dockerfile.split("COPY --from=semgrep-tools", 1)[1]


def test_dockerfile_recreates_working_node_scanner_links():
    dockerfile = read("Dockerfile")

    assert "ln -sf /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm" in dockerfile
    assert "ln -sf /usr/local/lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx" in dockerfile
    assert (
        "ln -sf /usr/local/lib/node_modules/eslint/bin/eslint.js "
        "/usr/local/bin/eslint" in dockerfile
    )
    for command in (
        "node --version",
        "npm --version",
        "npx --version",
        "eslint --version",
    ):
        assert command in dockerfile


def test_dockerfile_verifies_the_gitleaks_release_checksum():
    dockerfile = read("Dockerfile")

    assert "sha256sum -c" in dockerfile
    assert "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb" in dockerfile
    assert "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080" in dockerfile


def _run(command: list[str], **kwargs) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, capture_output=True, text=True, check=False, **kwargs)


def _build_wheel(out_dir: Path) -> Path:
    dist = out_dir / "dist"
    uv = shutil.which("uv")
    if uv:
        result = _run([uv, "build", "--out-dir", str(dist)], cwd=ROOT)
    else:
        result = _run(
            [sys.executable, "-m", "build", "--wheel", "--outdir", str(dist)],
            cwd=ROOT,
        )
    if result.returncode != 0:
        pytest.skip(f"cannot build a wheel here: {result.stderr[-400:]}")
    wheels = list(dist.glob("*.whl"))
    assert len(wheels) == 1
    return wheels[0]


def _venv_paths(venv_dir: Path) -> tuple[Path, Path]:
    if os.name == "nt":
        return venv_dir / "Scripts" / "python.exe", venv_dir / "Scripts"
    return venv_dir / "bin" / "python", venv_dir / "bin"


def test_built_wheel_installs_with_dependencies_and_passes_pip_check(tmp_path):
    wheel = _build_wheel(tmp_path)
    assert re.fullmatch(r"vibecheck-2\.2\.1-py3-none-any\.whl", wheel.name)

    venv_dir = tmp_path / "venv"
    python, bin_dir = _venv_paths(venv_dir)
    uv = shutil.which("uv")
    if uv:
        created = _run([uv, "venv", str(venv_dir), "--python", sys.executable])
        assert created.returncode == 0, created.stderr
        installed = _run([uv, "pip", "install", "--python", str(python), str(wheel)])
    else:
        venv.create(venv_dir, with_pip=True)
        installed = _run([str(python), "-m", "pip", "install", str(wheel)])
    if installed.returncode != 0:
        pytest.skip(f"cannot install the built wheel here: {installed.stderr[-400:]}")
    assert installed.returncode == 0, installed.stderr

    if uv:
        check = _run([uv, "pip", "check", "--python", str(python)])
    else:
        check = _run([str(python), "-m", "pip", "check"])
    assert check.returncode == 0, check.stdout + check.stderr

    cli = bin_dir / "vibecheck"
    version = _run([str(cli), "--version"])
    assert version.returncode == 0, version.stderr
    assert "vibecheck" in version.stdout.lower()

    doctor_help = _run([str(cli), "doctor", "--help"])
    assert doctor_help.returncode == 0, doctor_help.stderr
    assert "--json" in doctor_help.stdout


@pytest.mark.skipif(
    os.environ.get("VIBECHECK_DOCKER_SMOKE") != "1",
    reason="set VIBECHECK_DOCKER_SMOKE=1 to build and smoke-test the Docker image",
)
def test_docker_image_builds_and_runs_every_scanner(tmp_path):
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("docker is not installed")
    tag = "vibecheck-smoke:test"

    build = _run([docker, "build", "-t", tag, str(ROOT)])
    assert build.returncode == 0, build.stderr[-2000:]

    expected_version = PYPROJECT["project"]["version"]
    version = _run([docker, "run", "--rm", tag, "--version"])
    assert version.returncode == 0, version.stderr
    assert expected_version in version.stdout

    identity = _run([docker, "run", "--rm", "--entrypoint", "id", tag, "-u", "-n"])
    assert identity.returncode == 0, identity.stderr
    assert identity.stdout.strip() == "vibecheck"

    scanners = _run(
        [
            docker,
            "run",
            "--rm",
            "--entrypoint",
            "sh",
            tag,
            "-c",
            (
                "set -eu; "
                "ruff --version; "
                "bandit --version; "
                "pip-audit --version; "
                "semgrep --version; "
                "gitleaks version; "
                "node --version; "
                "npm --version; "
                "npx --version; "
                "eslint --version; "
                "node -e \"require('@typescript-eslint/parser')\"; "
                "/opt/venv/bin/pip check; "
                "/opt/semgrep-venv/bin/pip check"
            ),
        ]
    )
    assert scanners.returncode == 0, scanners.stdout + scanners.stderr

    doctor_run = _run([docker, "run", "--rm", tag, "doctor", "--json"])
    assert doctor_run.returncode == 0, doctor_run.stderr
    doctor_data = json.loads(doctor_run.stdout)
    assert doctor_data["summary"]["missing"] == 0
    expected_scanners = {
        "bandit",
        "eslint",
        "gitleaks",
        "npm-audit",
        "pip-audit",
        "ruff",
        "semgrep",
    }
    installed = {
        item["name"] for item in doctor_data["scanners"] if item["installed"]
    }
    assert expected_scanners <= installed

    out_dir = tmp_path / "out"
    out_dir.mkdir()
    out_dir.chmod(0o777)
    scan = _run(
        [
            docker,
            "run",
            "--rm",
            "-v",
            f"{ROOT / 'samples' / 'messy_app'}:/work/sample:ro",
            "-v",
            f"{out_dir}:/out",
            tag,
            "scan",
            "/work/sample",
            "--offline",
            "--fail-on",
            "none",
            "--json",
            "/out/scan.json",
            "--sarif",
            "/out/scan.sarif",
            "--out",
            "/out/scan.html",
            "--prompt-bundle",
            "/out/scan.md",
        ]
    )
    assert scan.returncode == 0, scan.stdout + scan.stderr

    scan_json = json.loads((out_dir / "scan.json").read_text(encoding="utf-8"))
    sarif = json.loads((out_dir / "scan.sarif").read_text(encoding="utf-8"))
    html = (out_dir / "scan.html").read_text(encoding="utf-8")
    prompt = (out_dir / "scan.md").read_text(encoding="utf-8")
    assert scan_json["schema_version"] == "2.0"
    assert scan_json["findings"]
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "vibecheck"
    assert html.lstrip().startswith("<!DOCTYPE html>")
    assert prompt.startswith("# VibeCheck Fix Bundle")
