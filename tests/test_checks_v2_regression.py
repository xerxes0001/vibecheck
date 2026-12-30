import importlib
import json

from vibecheck.checks.auth_session import AuthSessionCheck
from vibecheck.checks.debug_and_cors import DebugAndCorsCheck
from vibecheck.checks.env_files import (
    EnvMissingFromExampleCheck,
    EnvNotIgnoredCheck,
)
from vibecheck.checks.hardcoded_secrets import HardcodedSecretsCheck
from vibecheck.checks.nonexistent_packages import _http_exists
from vibecheck.checks.orphan_api_routes import OrphanApiRoutesCheck
from vibecheck.checks.placeholders import PlaceholdersCheck
from vibecheck.checks.swallowed_errors import SwallowedErrorsCheck
from vibecheck.checks.undeclared_imports import UndeclaredImportsCheck
from vibecheck.models import model_to_dict
from vibecheck.redaction import redact_text

ORIGINAL_MODULES = (
    "undeclared_imports",
    "nonexistent_packages",
    "placeholders",
    "swallowed_errors",
    "hardcoded_secrets",
    "orphan_api_routes",
    "env_files",
    "debug_and_cors",
)


def write(tmp_path, name, text):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_placeholder_marker_inside_a_data_string_does_not_fire(tmp_path):
    write(tmp_path, "app.py", 'message = "TODO: explain the empty state"\n')

    assert PlaceholdersCheck().run(tmp_path) == []


def test_placeholder_marker_inside_a_comment_still_fires(tmp_path):
    write(tmp_path, "app.py", "def run():\n    # TODO: implement this\n    return 1\n")

    findings = PlaceholdersCheck().run(tmp_path)

    assert len(findings) == 1
    assert findings[0].rule == "placeholder-marker"


def test_non_utf8_source_is_bounded_and_scanned_without_crashing(tmp_path):
    path = tmp_path / "broken.py"
    path.write_bytes(b"def broken():\n    # TODO \xff finish\n    return 1\n")

    findings = PlaceholdersCheck().run(tmp_path)

    assert len(findings) == 1
    assert findings[0].snippet == redact_text(findings[0].snippet)


def test_multiline_javascript_empty_catch_fires(tmp_path):
    write(
        tmp_path,
        "server.js",
        "try {\n  run();\n} catch (error) {\n  // ignored on purpose\n}\n",
    )

    findings = SwallowedErrorsCheck().run(tmp_path)

    assert len(findings) == 1
    assert findings[0].rule == "swallowed-error"


def test_contextlib_suppress_is_not_a_swallowed_error(tmp_path):
    write(
        tmp_path,
        "cleanup.py",
        "import contextlib\n\n"
        "with contextlib.suppress(OSError):\n"
        "    cleanup()\n",
    )

    assert SwallowedErrorsCheck().run(tmp_path) == []


def test_contextlib_suppress_of_exception_is_a_swallowed_error(tmp_path):
    write(
        tmp_path,
        "cleanup.py",
        "import contextlib\n\n"
        "with contextlib.suppress(Exception):\n"
        "    cleanup()\n",
    )

    findings = SwallowedErrorsCheck().run(tmp_path)

    assert len(findings) == 1
    assert findings[0].rule == "swallowed-error"
    assert findings[0].line == 3


def test_aliased_suppress_of_base_exception_is_a_swallowed_error(tmp_path):
    write(
        tmp_path,
        "cleanup.py",
        "from contextlib import suppress as quiet\n\n"
        "with quiet(OSError, BaseException):\n"
        "    cleanup()\n",
    )

    findings = SwallowedErrorsCheck().run(tmp_path)

    assert len(findings) == 1
    assert findings[0].rule == "swallowed-error"


def test_wildcard_contextlib_import_broad_suppress_is_a_swallowed_error(tmp_path):
    write(
        tmp_path,
        "cleanup.py",
        "from contextlib import *\n\n"
        "with suppress(Exception):\n"
        "    cleanup()\n",
    )

    findings = SwallowedErrorsCheck().run(tmp_path)

    assert len(findings) == 1
    assert findings[0].rule == "swallowed-error"


def test_http_exists_rejects_non_https_url_before_opening(monkeypatch):
    called = False

    def fail_if_called(_opener, request, timeout=0.0):
        nonlocal called
        called = True
        raise AssertionError("urlopen must not be called")

    monkeypatch.setattr("urllib.request.OpenerDirector.open", fail_if_called)

    assert _http_exists("file:///etc/passwd") is None
    assert not called


def test_secret_query_redaction_is_exact():
    text = "https://example.test/?token=AKIA1234567890B3VC"

    assert redact_text(text) == (
        "https://example.test/?token=AKIA************B3VC"
    )


def test_env_ignore_negation_reopens_the_file(tmp_path):
    write(tmp_path, ".env", "TOKEN=example\n")
    write(tmp_path, ".gitignore", ".env\n!.env\n")

    findings = EnvNotIgnoredCheck().run(tmp_path)

    assert len(findings) == 1
    assert findings[0].canonical_rule_id == "vibecheck.secrets.unignored-env-file"


def test_namespace_local_package_import_is_not_undeclared(tmp_path):
    write(
        tmp_path,
        "pyproject.toml",
        '[project]\nname = "acme-api"\nversion = "0.1.0"\ndependencies = []\n',
    )
    write(
        tmp_path,
        "services/api/acme_api/routes.py",
        "def health():\n    return {'ok': True}\n",
    )
    write(
        tmp_path,
        "services/api/main.py",
        "from acme_api.routes import health\n",
    )

    assert UndeclaredImportsCheck().run(tmp_path) == []


def test_structured_secret_literal_is_masked_in_models(tmp_path):
    secret = "demo" + "-value-123"
    write(tmp_path, "config.py", f'secrets = {{"api_key": "{secret}"}}\n')

    findings = HardcodedSecretsCheck().run(tmp_path)

    assert len(findings) == 1
    serialized = json.dumps([model_to_dict(finding) for finding in findings])
    assert secret not in serialized
    assert findings[0].snippet == redact_text(findings[0].snippet)


def test_original_modules_export_check_protocol_and_rule_metadata():
    for module_name in ORIGINAL_MODULES:
        module = importlib.import_module(f"vibecheck.checks.{module_name}")
        checks = module.CHECKS
        metadata = module.RULE_METADATA
        assert checks
        assert metadata
        declared = {
            rule_id
            for check in checks
            for rule_id in check.rule_ids
        }
        assert declared == {rule.id for rule in metadata}


def test_plain_cors_negative_remains_clean(tmp_path):
    write(tmp_path, "server.js", 'app.use(cors({origin: "https://example.com"}));\n')

    assert DebugAndCorsCheck().run(tmp_path) == []


def test_python_attribute_and_subscript_secret_assignments_are_detected(tmp_path):
    first = "client" + "secretvalue123"
    second = "another" + "secretvalue123"
    write(
        tmp_path,
        "config.py",
        "class Client:\n"
        "    def set_values(self):\n"
        f'        self.api_key = "{first}"\n'
        f'        config["api_key"] = "{second}"\n',
    )

    findings = HardcodedSecretsCheck().run(tmp_path)

    assert len(findings) == 2
    assert all(finding.category.value == "secrets" for finding in findings)
    assert first not in json.dumps([model_to_dict(item) for item in findings])
    assert second not in json.dumps([model_to_dict(item) for item in findings])


def test_empty_short_and_configuration_constant_values_do_not_fire(tmp_path):
    write(
        tmp_path,
        "config.py",
        'API_KEY = ""\n'
        'TOKEN = "short"\n'
        'TOKEN_HEADER = "Authorization"\n'
        'PASSWORD_MIN_LENGTH = "8"\n',
    )
    write(
        tmp_path,
        "config.js",
        'const apiKey = "";\n'
        'const token = "short";\n'
        'const tokenHeader = "Authorization";\n'
        'const passwordMinLength = "8";\n',
    )

    assert HardcodedSecretsCheck().run(tmp_path) == []


def test_javascript_env_detection_requires_known_roots(tmp_path):
    write(tmp_path, ".env.example", "APP_NAME=\n")
    write(
        tmp_path,
        "app.js",
        "const home = env.HOME;\n"
        'const database = Deno.env.get("DATABASE_URL");\n',
    )

    findings = EnvMissingFromExampleCheck().run(tmp_path)

    assert [finding.symbol for finding in findings] == ["DATABASE_URL"]


def test_legacy_check_return_values_redact_their_own_snippets(tmp_path):
    raw = "AKIA" + "1234567890B3VC"
    write(tmp_path, "app.py", "@app.get('/api/items')\ndef items():\n    return []\n")
    write(tmp_path, "static/app.js", f'fetch("/api/missing?token={raw}");\n')

    findings = OrphanApiRoutesCheck().run(tmp_path)

    assert len(findings) == 1
    assert raw not in findings[0].snippet
    assert "AKIA************B3VC" in findings[0].snippet


def test_token_attribute_comparisons_are_not_mock_bypasses(tmp_path):
    write(
        tmp_path,
        "tokenizer.py",
        'def scan(token, value_token):\n'
        '    if token.kind != "string":\n'
        "        return False\n"
        '    if value_token.value.lower() == "false":\n'
        "        return False\n"
        "    return True\n",
    )

    assert AuthSessionCheck().run(tmp_path) == []


def test_env_names_and_enum_values_are_not_hardcoded_secrets(tmp_path):
    write(
        tmp_path,
        "settings.py",
        'API_KEY_ENV = "VIBECHECK_AI_API_KEY"\n'
        'MOVED_SECRET = "moved_secret"\n',
    )

    assert HardcodedSecretsCheck().run(tmp_path) == []


def test_hardcoded_secrets_ignores_syntax_error_python(tmp_path):
    write(tmp_path, "broken.py", "def broken(:\n")

    assert HardcodedSecretsCheck().run(tmp_path) == []
