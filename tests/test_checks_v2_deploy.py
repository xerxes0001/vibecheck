from collections import Counter
from pathlib import Path

from vibecheck.checks import build_check_context
from vibecheck.checks.deploy_config import (
    CHECKS,
    RULE_METADATA,
    DeployConfigCheck,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "checks_v2" / "deploy"


def _findings(path: Path):
    return DeployConfigCheck().run(build_check_context(path))


def test_positive_dockerfile_findings_cover_all_container_rules():
    findings = _findings(FIXTURES / "positive" / "Dockerfile")
    rules = {finding.canonical_rule_id for finding in findings}

    assert rules == {
        "vibecheck.deploy.non-root-container",
        "vibecheck.deploy.secret-in-build-arg",
        "vibecheck.deploy.chmod-777",
        "vibecheck.deploy.unpinned-base-image",
    }
    assert len(findings) == 5
    assert all("$SESSION_SECRET" not in finding.snippet for finding in findings)


def test_positive_python_and_javascript_sinks_cover_shell_sql_and_path_rules():
    findings = _findings(FIXTURES / "positive")
    by_file = Counter(finding.file for finding in findings)

    assert by_file["Dockerfile"] == 5
    assert by_file["app.py"] == 3
    assert by_file["server.js"] == 3
    assert {
        "vibecheck.deploy.shell-injection",
        "vibecheck.deploy.sql-injection",
        "vibecheck.deploy.path-traversal",
    } <= {finding.canonical_rule_id for finding in findings}


def test_safe_dockerfile_parameterized_sql_and_contained_paths_are_clean():
    assert _findings(FIXTURES / "negative") == []


def test_comments_strings_and_non_final_stage_traps_are_clean():
    assert _findings(FIXTURES / "adversarial") == []


def test_deploy_check_declares_discoverable_metadata():
    assert len(CHECKS) == 1
    assert CHECKS[0].name == "deploy-config-risks"
    assert {rule.id for rule in RULE_METADATA} == set(CHECKS[0].rule_ids)


def test_python_os_path_join_with_request_input_is_path_traversal(tmp_path):
    (tmp_path / "app.py").write_text(
        "import os\n"
        "from flask import request\n"
        "def handler():\n"
        "    name = request.args['file']\n"
        "    path = os.path.join('/srv/data', name)\n",
        encoding="utf-8",
    )

    findings = _findings(tmp_path)

    assert len(findings) == 1
    assert findings[0].canonical_rule_id == "vibecheck.deploy.path-traversal"


def test_tokenizers_parallelism_is_not_a_secret_build_argument(tmp_path):
    (tmp_path / "Dockerfile").write_text(
        "FROM python:3.11-slim\n"
        "ENV TOKENIZERS_PARALLELISM=false\n"
        "USER 65532\n",
        encoding="utf-8",
    )

    assert _findings(tmp_path) == []


def test_scratch_final_stage_needs_no_user_instruction(tmp_path):
    (tmp_path / "Dockerfile").write_text(
        "FROM scratch\n"
        "COPY app /app\n",
        encoding="utf-8",
    )

    assert _findings(tmp_path) == []
