"""Two tests per built-in check: one that should fire, one that should not."""

from __future__ import annotations

from pathlib import Path

from vibecheck.checks import run_checks
from vibecheck.checks.debug_and_cors import DebugAndCorsCheck
from vibecheck.checks.env_files import EnvMissingFromExampleCheck, EnvNotIgnoredCheck
from vibecheck.checks.hardcoded_secrets import HardcodedSecretsCheck
from vibecheck.checks.nonexistent_packages import NonexistentPackagesCheck
from vibecheck.checks.orphan_api_routes import OrphanApiRoutesCheck
from vibecheck.checks.placeholders import PlaceholdersCheck
from vibecheck.checks.swallowed_errors import SwallowedErrorsCheck
from vibecheck.checks.undeclared_imports import UndeclaredImportsCheck

SAMPLE = Path(__file__).resolve().parents[1] / "samples" / "messy_app"
CLEAN = Path(__file__).resolve().parents[1] / "samples" / "clean_app"


def write(tmp_path, name, text):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


# 1. Undeclared imports


def test_undeclared_import_fires(tmp_path):
    write(tmp_path, "requirements.txt", "flask==3.0.0\n")
    write(tmp_path, "app.py", "import requests\n")

    findings = UndeclaredImportsCheck().run(tmp_path)

    assert any("requests" in finding.title for finding in findings)


def test_declared_import_does_not_fire(tmp_path):
    write(tmp_path, "requirements.txt", "flask==3.0.0\nrequests==2.31.0\n")
    write(tmp_path, "app.py", "import requests\nimport os\n")

    assert UndeclaredImportsCheck().run(tmp_path) == []


# 2. Nonexistent packages


def test_nonexistent_package_fires(tmp_path):
    write(tmp_path, "requirements.txt", "reqeusts==2.31.0\n")

    check = NonexistentPackagesCheck(lookup=lambda name, eco: False)
    findings = check.run(tmp_path)

    assert len(findings) == 1
    assert "reqeusts" in findings[0].title


def test_unknown_lookup_result_does_not_fire(tmp_path):
    write(tmp_path, "requirements.txt", "requests==2.31.0\n")

    check = NonexistentPackagesCheck(lookup=lambda name, eco: None)

    assert check.run(tmp_path) == []


# 3. Placeholders


def test_placeholder_marker_fires(tmp_path):
    write(tmp_path, "app.py", "def run():\n    # TODO: write this\n    return 1\n")

    findings = PlaceholdersCheck().run(tmp_path)

    assert any(finding.rule == "placeholder-marker" for finding in findings)


def test_real_function_does_not_fire(tmp_path):
    write(tmp_path, "app.py", "def run(value):\n    return value + 1\n")

    assert PlaceholdersCheck().run(tmp_path) == []


# 4. Swallowed errors


def test_empty_except_fires(tmp_path):
    write(tmp_path, "app.py", "try:\n    go()\nexcept Exception:\n    pass\n")

    assert SwallowedErrorsCheck().run(tmp_path)


def test_handled_error_does_not_fire(tmp_path):
    write(tmp_path, "app.py", "try:\n    go()\nexcept Exception as error:\n    log(error)\n")

    assert SwallowedErrorsCheck().run(tmp_path) == []


# 5. Hardcoded secrets


def test_hardcoded_password_fires_and_is_masked(tmp_path):
    write(tmp_path, "config.py", 'DB_PASSWORD = "a-very-real-looking-password"\n')

    findings = HardcodedSecretsCheck().run(tmp_path)

    assert len(findings) == 1
    assert "a-very-real-looking-password" not in findings[0].plain_explanation
    assert "a-very-real-looking-password" not in findings[0].snippet


def test_env_read_does_not_fire(tmp_path):
    write(tmp_path, "config.py", 'DB_PASSWORD = os.environ["DB_PASSWORD"]\n')

    assert HardcodedSecretsCheck().run(tmp_path) == []


# 6. Orphan API routes


def test_missing_backend_route_fires(tmp_path):
    write(tmp_path, "app.py", "@app.get('/api/items')\ndef items():\n    return []\n")
    write(tmp_path, "static/app.js", 'fetch("/api/users");\n')

    findings = OrphanApiRoutesCheck().run(tmp_path)

    assert len(findings) == 1
    assert "/api/users" in findings[0].title


def test_defined_backend_route_does_not_fire(tmp_path):
    write(tmp_path, "app.py", "@app.get('/api/items')\ndef items():\n    return []\n")
    write(tmp_path, "static/app.js", 'fetch("/api/items");\n')

    assert OrphanApiRoutesCheck().run(tmp_path) == []


# 7. Environment variables missing from the example file


def test_undocumented_env_var_fires(tmp_path):
    write(tmp_path, ".env.example", "API_TOKEN=\n")
    write(tmp_path, "app.py", 'url = os.environ["DATABASE_URL"]\n')

    findings = EnvMissingFromExampleCheck().run(tmp_path)

    assert len(findings) == 1
    assert "DATABASE_URL" in findings[0].title


def test_documented_env_var_does_not_fire(tmp_path):
    write(tmp_path, ".env.example", "API_TOKEN=\nDATABASE_URL=\n")
    write(tmp_path, "app.py", 'url = os.environ["DATABASE_URL"]\n')

    assert EnvMissingFromExampleCheck().run(tmp_path) == []


# 8. A .env file git would commit


def test_env_file_without_gitignore_entry_fires(tmp_path):
    write(tmp_path, ".env", "SECRET=1\n")
    write(tmp_path, ".gitignore", "__pycache__/\n")

    assert EnvNotIgnoredCheck().run(tmp_path)


def test_env_file_ignored_does_not_fire(tmp_path):
    write(tmp_path, ".env", "SECRET=1\n")
    write(tmp_path, ".gitignore", ".env\n__pycache__/\n")

    assert EnvNotIgnoredCheck().run(tmp_path) == []


# 9. Debug mode and open CORS


def test_debug_and_open_cors_fire(tmp_path):
    write(tmp_path, "app.py", "DEBUG = True\n")
    write(tmp_path, "server.js", "app.use(cors());\n")

    findings = DebugAndCorsCheck().run(tmp_path)

    rules = {finding.rule for finding in findings}
    assert "debug-enabled" in rules
    assert "cors-open" in rules


def test_production_settings_do_not_fire(tmp_path):
    write(tmp_path, "app.py", "DEBUG = False\n")
    write(tmp_path, "server.js", 'app.use(cors({origin: "https://example.com"}));\n')

    assert DebugAndCorsCheck().run(tmp_path) == []


# The whole set against the sample


def test_every_check_fires_on_the_messy_sample():
    findings, statuses = run_checks(SAMPLE, offline=True)

    rules = {finding.rule for finding in findings}
    assert "undeclared-import" in rules
    assert "placeholder-marker" in rules
    assert "swallowed-error" in rules
    assert "hardcoded-secret" in rules
    assert "orphan-api-route" in rules
    assert "env-not-documented" in rules
    assert "env-not-ignored" in rules
    assert "debug-enabled" in rules
    assert "cors-open" in rules
    ran = [name for name, status, _ in statuses if status == "ran"]
    assert len(ran) == 8  # everything except the offline-skipped package lookup


def test_offline_skips_the_package_lookup():
    _, statuses = run_checks(SAMPLE, offline=True)

    by_name = {name: status for name, status, _ in statuses}
    assert by_name["nonexistent-packages"] == "skipped"


# No false alarms


def test_the_clean_sample_produces_no_findings():
    findings, statuses = run_checks(CLEAN, offline=True)

    assert findings == []
    assert any(status == "ran" for _, status, _ in statuses)
