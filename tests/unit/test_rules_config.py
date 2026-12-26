"""Contract tests for the bundled Gitleaks and Semgrep configurations."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import vibecheck
from vibecheck.explain import TemplateLibrary
from vibecheck.models import Confidence, Severity

RULES_DIR = Path(vibecheck.__file__).resolve().parent / "rules"
GITLEAKS_CONFIG = RULES_DIR / "gitleaks.toml"
SEMGREP_CONFIG = RULES_DIR / "semgrep" / "vibecheck.yml"

GITLEAKS_RULE_IDS = (
    "vibecheck-aws-access-token",
    "vibecheck-github-pat",
    "vibecheck-slack-token",
    "vibecheck-stripe-key",
    "vibecheck-google-api-key",
    "vibecheck-private-key",
)

EXPECTED_GITLEAKS_REGEXES = {
    "vibecheck-aws-access-token": r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b",
    "vibecheck-github-pat": (
        r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{16,}\b"
        r"|\bgithub_pat_[A-Za-z0-9_]{16,}\b"
    ),
    "vibecheck-slack-token": r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
    "vibecheck-stripe-key": r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b",
    "vibecheck-google-api-key": r"\bAIza[0-9A-Za-z_-]{35}\b",
    "vibecheck-private-key": (
        r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?"
        r"-----END [A-Z0-9 ]*PRIVATE KEY-----"
    ),
}

SEMGREP_RULE_IDS = (
    "vibecheck-py-verify-false",
    "vibecheck-js-innerhtml-assignment",
    "vibecheck-sql-string-building",
    "vibecheck-js-eval",
    "vibecheck-js-child-process-exec-interpolation",
    "vibecheck-py-subprocess-shell-true",
)

EXPECTED_SEMGREP_CATEGORIES = {
    "vibecheck-py-verify-false": "tls-verify",
    "vibecheck-js-innerhtml-assignment": "xss",
    "vibecheck-sql-string-building": "sql-injection",
    "vibecheck-js-eval": "code-execution",
    "vibecheck-js-child-process-exec-interpolation": "command-injection",
    "vibecheck-py-subprocess-shell-true": "command-injection",
}

EXPECTED_SEMGREP_LANGUAGES = {
    "vibecheck-py-verify-false": ["python"],
    "vibecheck-js-innerhtml-assignment": ["javascript", "typescript"],
    "vibecheck-sql-string-building": ["python"],
    "vibecheck-js-eval": ["javascript", "typescript"],
    "vibecheck-js-child-process-exec-interpolation": ["javascript", "typescript"],
    "vibecheck-py-subprocess-shell-true": ["python"],
}


def _fake_pem(label: str, body: str) -> str:
    begin = "-----BEGIN " + label + "-----"
    end = "-----END " + label + "-----"
    return begin + "\n" + body + "\n" + end


def _fake_samples_by_rule() -> dict[str, tuple[str, ...]]:
    return {
        "vibecheck-aws-access-token": (
            "AKIA" + "VIBETESTFAKE" + "0001",
            "ASIA" + "1234567890ABCDEF",
        ),
        "vibecheck-github-pat": (
            "ghp_" + "a" * 36,
            "gho_" + "b" * 36,
            "ghu_" + "c" * 36,
            "ghs_" + "d" * 36,
            "ghr_" + "e" * 36,
            "github_pat_" + "A" * 22,
        ),
        "vibecheck-slack-token": (
            "xoxa-" + "1234567890-" + "abcdef",
            "xoxb-" + "1234567890-" + "abcdef",
            "xoxp-" + "1234567890-" + "abcdef",
            "xoxr-" + "1234567890-" + "abcdef",
            "xoxs-" + "1234567890-" + "abcdef",
        ),
        "vibecheck-stripe-key": (
            "sk_live_" + "A1b2C3d4E5f6G7h8",
            "sk_test_" + "B2c3D4e5F6g7H8i9",
            "rk_live_" + "C3d4E5f6G7h8I9j0",
            "rk_test_" + "D4e5F6g7H8i9J0k1",
        ),
        "vibecheck-google-api-key": ("AIza" + ("Ab3" * 11) + "Z9",),
        "vibecheck-private-key": (
            _fake_pem("RSA PRIVATE KEY", "MIIEowIBAAKCAQEA"),
            _fake_pem("PRIVATE KEY", "MIIBVQIBADANBg"),
            _fake_pem("EC PRIVATE KEY", "MHcCAQEE"),
        ),
    }


def test_gitleaks_config_is_curated_valid_and_complete() -> None:
    raw = GITLEAKS_CONFIG.read_text(encoding="utf-8")
    data = tomllib.loads(raw)
    assert set(data) == {"rules"}
    assert "[extend]" not in raw
    assert "useDefault" not in raw
    assert "allowlist" not in raw.lower()
    assert "samples/" not in raw
    assert re.search(r"/(?:home|root|Users|tmp)/", raw) is None

    rules = data["rules"]
    assert isinstance(rules, list)
    assert len(rules) == len(GITLEAKS_RULE_IDS)
    assert [rule["id"] for rule in rules] == list(GITLEAKS_RULE_IDS)

    samples = _fake_samples_by_rule()
    for rule in rules:
        assert isinstance(rule, dict)
        rule_id = rule["id"]
        assert set(rule) <= {"id", "description", "regex", "keywords", "entropy"}
        assert isinstance(rule["description"], str) and rule["description"].strip()
        regex = rule["regex"]
        assert isinstance(regex, str)
        assert regex == EXPECTED_GITLEAKS_REGEXES[rule_id]
        compiled = re.compile(regex)
        keywords = rule.get("keywords", [])
        assert isinstance(keywords, list)
        for keyword in keywords:
            assert isinstance(keyword, str)
            assert keyword and keyword == keyword.lower()
        for sample in samples[rule_id]:
            text = f"before {sample} after"
            assert compiled.search(text), rule_id
            assert compiled.search(f"before\n{sample}\nafter"), rule_id
            if keywords:
                assert any(keyword in text.lower() for keyword in keywords), rule_id
        assert not compiled.search("ordinary code and prose with no credentials")


def _semgrep_rule_blocks(raw: str) -> dict[str, str]:
    blocks: dict[str, str] = {}
    current_id: str | None = None
    current_lines: list[str] = []
    for line in raw.splitlines():
        match = re.match(r"^  - id:\s*['\"]?([A-Za-z0-9._-]+)['\"]?\s*$", line)
        if match:
            if current_id is not None:
                blocks[current_id] = "\n".join(current_lines)
            current_id = match.group(1)
            current_lines = [line]
        elif current_id is not None:
            current_lines.append(line)
    if current_id is not None:
        blocks[current_id] = "\n".join(current_lines)
    return blocks


def _strip_quotes(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def _block_patterns(block: str) -> list[str]:
    patterns: list[str] = []
    for line in block.splitlines():
        match = re.match(r"^\s*(?:-\s+)?pattern:\s*(.+?)\s*$", line)
        if match:
            patterns.append(_strip_quotes(match.group(1)))
    return patterns


def _metavariable_regex(block: str) -> tuple[str, str] | None:
    metavariable = re.search(r"^\s*metavariable:\s*(\S+)\s*$", block, re.MULTILINE)
    regex = re.search(r"^\s*regex:\s*(.+?)\s*$", block, re.MULTILINE)
    if metavariable is None or regex is None:
        return None
    return metavariable.group(1), _strip_quotes(regex.group(1))


_SEMGREP_TOKEN_RE = re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*|\.\.\.")


def _semgrep_simple_match(pattern: str, source: str) -> bool:
    """Approximate structural matching for the simple bundled patterns.

    Semgrep is not installed in every local/CI test environment, so this
    checks the expression shape for our concrete sample lines.
    """
    pieces: list[str] = [r"^\s*"]
    seen: set[str] = set()
    position = 0
    for match in _SEMGREP_TOKEN_RE.finditer(pattern):
        pieces.append(re.escape(pattern[position : match.start()]))
        token = match.group(0)
        if token == "...":
            pieces.append(".*?")
        else:
            name = token[1:]
            if name in seen:
                pieces.append(f"(?P={name})")
            else:
                seen.add(name)
                pieces.append(f"(?P<{name}>.+?)")
        position = match.end()
    pieces.append(re.escape(pattern[position:]))
    pieces.append(r"\s*$")
    return re.search("".join(pieces), source, flags=re.DOTALL) is not None


def _validate_semgrep_yaml_if_available(raw: str) -> None:
    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        return
    parsed = yaml.safe_load(raw)
    assert isinstance(parsed, dict)
    assert set(parsed) == {"rules"}
    rules = parsed["rules"]
    assert isinstance(rules, list)
    assert len(rules) == len(SEMGREP_RULE_IDS)
    assert [rule["id"] for rule in rules] == list(SEMGREP_RULE_IDS)
    for rule in rules:
        assert isinstance(rule, dict)
        rule_id = rule["id"]
        assert rule["languages"] == EXPECTED_SEMGREP_LANGUAGES[rule_id]
        assert rule["severity"] == "ERROR"
        assert isinstance(rule["message"], str) and rule["message"].strip()
        assert rule["metadata"] == {"category": EXPECTED_SEMGREP_CATEGORIES[rule_id]}
        assert "pattern" in rule or "pattern-either" in rule or "patterns" in rule


def test_semgrep_config_is_local_and_structurally_valid() -> None:
    raw = SEMGREP_CONFIG.read_text(encoding="utf-8")
    assert raw.startswith("rules:\n")
    assert "\t" not in raw
    assert "useDefault" not in raw
    assert "allowlist" not in raw.lower()
    assert "registry" not in raw.lower()
    assert "auto" not in raw.lower()
    assert "samples/" not in raw
    assert re.search(r"/(?:home|root|Users|tmp)/", raw) is None

    blocks = _semgrep_rule_blocks(raw)
    assert tuple(blocks) == SEMGREP_RULE_IDS
    for rule_id, block in blocks.items():
        assert "severity: ERROR" in block
        assert f"category: {EXPECTED_SEMGREP_CATEGORIES[rule_id]}" in block
        languages = "languages: [" + ", ".join(EXPECTED_SEMGREP_LANGUAGES[rule_id]) + "]"
        assert languages in block
        assert re.search(r"^\s*message:\s*\S", block, re.MULTILINE)
        assert _block_patterns(block), rule_id

    _validate_semgrep_yaml_if_available(raw)


def test_semgrep_sql_rule_matches_sample_query_building() -> None:
    blocks = _semgrep_rule_blocks(SEMGREP_CONFIG.read_text(encoding="utf-8"))
    patterns = _block_patterns(blocks["vibecheck-sql-string-building"])
    assert patterns == [
        "$CURSOR.execute($SQL + $VAL)",
        "$CURSOR.execute($SQL % $VAL)",
        "$CURSOR.execute($SQL.format(...))",
    ]
    samples = (
        'cursor.execute("SELECT ..." + username)',
        'cursor.execute("SELECT id, email FROM users WHERE username = \'" + username + "\'")',
        "cursor.execute(\"SELECT * FROM users WHERE name = '%s'\" % username)",
        "cursor.execute(\"SELECT * FROM users WHERE name = '{}'\".format(username))",
    )
    for sample in samples:
        assert any(_semgrep_simple_match(pattern, sample) for pattern in patterns), sample
    parameterized = 'cursor.execute("SELECT * FROM users WHERE name = ?", (username,))'
    assert not any(_semgrep_simple_match(pattern, parameterized) for pattern in patterns)


def test_semgrep_verify_false_rule_matches_sample() -> None:
    blocks = _semgrep_rule_blocks(SEMGREP_CONFIG.read_text(encoding="utf-8"))
    patterns = _block_patterns(blocks["vibecheck-py-verify-false"])
    assert patterns == ["requests.$METHOD(..., verify=False, ...)"]
    assert any(
        _semgrep_simple_match(pattern, "requests.get(url, verify=False, timeout=5)")
        for pattern in patterns
    )
    assert any(
        _semgrep_simple_match(
            pattern,
            'requests.post(url, data={"a": 1}, verify=False, timeout=5)',
        )
        for pattern in patterns
    )
    assert not any(
        _semgrep_simple_match(pattern, "requests.get(url, verify=True, timeout=5)")
        for pattern in patterns
    )


def test_semgrep_remaining_rules_match_expected_shapes() -> None:
    blocks = _semgrep_rule_blocks(SEMGREP_CONFIG.read_text(encoding="utf-8"))

    innerhtml = _block_patterns(blocks["vibecheck-js-innerhtml-assignment"])
    assert innerhtml == ["$EL.innerHTML = $VALUE"]
    assert _semgrep_simple_match(innerhtml[0], "card.innerHTML = rawHtml")
    assert not _semgrep_simple_match(innerhtml[0], "card.textContent = rawHtml")

    eval_patterns = _block_patterns(blocks["vibecheck-js-eval"])
    assert eval_patterns == ["eval(...)"]
    assert _semgrep_simple_match(eval_patterns[0], "eval(userInput)")
    assert not _semgrep_simple_match(eval_patterns[0], "evaluate(userInput)")

    exec_block = blocks["vibecheck-js-child-process-exec-interpolation"]
    exec_patterns = _block_patterns(exec_block)
    assert exec_patterns == ["child_process.exec($CMD)", "exec($CMD)"]
    meta = _metavariable_regex(exec_block)
    assert meta is not None
    metavariable, regex_text = meta
    assert metavariable == "$CMD"
    command_regex = re.compile(regex_text)
    assert command_regex.search("`echo ${userInput}`")
    assert command_regex.search("`rm -rf ${target}`")
    assert not command_regex.search("`echo plain`")
    assert not command_regex.search('"echo hello"')
    for sample in ("child_process.exec(`echo ${userInput}`)", "exec(`rm -rf ${target}`)"):
        assert any(_semgrep_simple_match(pattern, sample) for pattern in exec_patterns)

    subprocess_patterns = _block_patterns(blocks["vibecheck-py-subprocess-shell-true"])
    assert subprocess_patterns == ["subprocess.$FUNC(..., shell=True, ...)"]
    assert _semgrep_simple_match(
        subprocess_patterns[0],
        'subprocess.run(["ls"], shell=True, check=True)',
    )
    assert _semgrep_simple_match(
        subprocess_patterns[0],
        "subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE)",
    )
    assert not _semgrep_simple_match(
        subprocess_patterns[0],
        'subprocess.run(["ls"], shell=False, check=True)',
    )


def test_catalog_covers_bundled_gitleaks_and_semgrep_rules() -> None:
    library = TemplateLibrary.load_bundled()
    for rule_id in GITLEAKS_RULE_IDS:
        full_id = f"gitleaks/{rule_id}"
        assert full_id in library
        rule = library.resolve(full_id)
        assert rule.unknown is False
        assert rule.severity is Severity.FIX_NOW
        assert rule.confidence is Confidence.HIGH
        assert rule.category == "secret"
    for rule_id, category in EXPECTED_SEMGREP_CATEGORIES.items():
        full_id = f"semgrep/{rule_id}"
        assert full_id in library
        rule = library.resolve(full_id)
        assert rule.unknown is False
        assert rule.severity is Severity.FIX_NOW
        assert rule.confidence is Confidence.HIGH
        assert rule.category == category

    catalog_toml = tomllib.loads((RULES_DIR / "catalog.toml").read_text(encoding="utf-8"))
    catalog_ids = set(catalog_toml["rules"])
    assert {f"gitleaks/{rule_id}" for rule_id in GITLEAKS_RULE_IDS} <= catalog_ids
    assert {f"semgrep/{rule_id}" for rule_id in EXPECTED_SEMGREP_CATEGORIES} <= catalog_ids
    assert {rule_id for rule_id in catalog_ids if rule_id.startswith("gitleaks/")} == {
        f"gitleaks/{rule_id}" for rule_id in GITLEAKS_RULE_IDS
    }
    assert {rule_id for rule_id in catalog_ids if rule_id.startswith("semgrep/")} == {
        f"semgrep/{rule_id}" for rule_id in EXPECTED_SEMGREP_CATEGORIES
    }
