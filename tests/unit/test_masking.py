"""Tests for VibeCheck masking and text-sanitising helpers."""

from __future__ import annotations

import pytest

from vibecheck import masking

# Documented fake values used only by tests; built from fragments so this file
# contains no complete credential-looking literal.
DEMO_AWS_VALUE = "AKIA" + "VIBETESTFAKE0001"
DEMO_PASSWORD_VALUE = "vibecheck-demo-" + "password-123"
FAKE_STRIPE_LIVE = "sk_live_" + "Aa1Bb2Cc3Dd4Ee5Ff6"
FAKE_STRIPE_RESTRICTED = "rk_test_" + "Zz9Yy8Xx7Ww6Vv5Uu4"
FAKE_GOOGLE_API_KEY = "AIza" + ("Ab-_" * 8) + "Z9X"
FAKE_GITHUB_FINE_GRAINED = "github_pat_" + "aB_" * 8
FAKE_SLACK_BOT = "xoxb-" + "1234567890-" + "abcdef"
FAKE_SLACK_USER = "xoxp-" + "1234567890-" + "abcdef"


def test_strip_control_chars_removes_ansi_and_controls() -> None:
    raw = "\x1b[31mred\x1b[0m\x1b]0;title\x07\x00ok\nnext\u2028line\x85end\x7f"
    cleaned = masking.strip_control_chars(raw)
    assert cleaned == "redok next line end"
    for bad in ("\x1b", "\x00", "\x07", "\x7f", "\n", "\u2028", "\x85"):
        assert bad not in cleaned


def test_sanitize_text_collapses_controls_and_caps() -> None:
    raw = "\x1b[31mHello\x1b[0m\n\n  world\u2028again\x00"
    assert masking.sanitize_text(raw) == "Hello world again"
    capped = masking.sanitize_text("a" * 50, max_len=10)
    assert len(capped) == 10
    assert capped.endswith("…")
    assert masking.sanitize_text("abc", max_len=10) == "abc"
    assert masking.sanitize_text("abc", max_len=0) == ""
    assert masking.sanitize_text("", max_len=10) == ""


def test_fake_sample_values_never_survive_masking() -> None:
    line = f'\x1b[32mDB_PASSWORD = "{DEMO_PASSWORD_VALUE}"\x1b[0m'
    masked = masking.mask_line(line)
    assert DEMO_PASSWORD_VALUE not in masked
    assert "DB_PASSWORD" in masked
    assert masking.REDACTED in masked
    assert "\x1b" not in masked
    assert DEMO_PASSWORD_VALUE not in masking.mask_secrets(DEMO_PASSWORD_VALUE)
    assert DEMO_AWS_VALUE not in masking.mask_secrets(DEMO_AWS_VALUE)
    assert DEMO_AWS_VALUE not in masking.mask_line(f"aws_key = '{DEMO_AWS_VALUE}'")


@pytest.mark.parametrize(
    "secret",
    [
        DEMO_AWS_VALUE,
        "ASIA" + "1234567890ABCDEF",
        "ghp_" + "a" * 36,
        "gho_" + "b" * 36,
        "ghu_" + "c" * 36,
        "ghs_" + "d" * 36,
        "ghr_" + "e" * 36,
        "github_pat_" + "A" * 22,
        "sk-proj-" + "x" * 24,
        "sk-" + "y" * 32,
        "xoxb-" + "1234567890-" + "abcdef",
        "xoxp-" + "1234567890-" + "abcdef",
        "xoxa-" + "1234567890-" + "abcdef",
        "xoxr-" + "1234567890-" + "abcdef",
        "xoxs-" + "1234567890-" + "abcdef",
        FAKE_STRIPE_LIVE,
        FAKE_STRIPE_RESTRICTED,
        FAKE_GOOGLE_API_KEY,
        FAKE_GITHUB_FINE_GRAINED,
    ],
)
def test_known_token_shapes_are_redacted(secret: str) -> None:
    masked = masking.mask_secrets(f"value is {secret} here")
    assert secret not in masked
    assert masking.REDACTED in masked


def test_stripe_keys_are_redacted() -> None:
    for secret in ("sk_live_" + "a" * 16, "sk_test_" + "b" * 24, FAKE_STRIPE_RESTRICTED):
        masked = masking.mask_secrets(f'stripe = "{secret}"')
        assert secret not in masked
        assert masking.REDACTED in masked


def test_google_api_key_is_redacted() -> None:
    assert len(FAKE_GOOGLE_API_KEY) == 39
    masked = masking.mask_secrets(f"maps key {FAKE_GOOGLE_API_KEY} used")
    assert FAKE_GOOGLE_API_KEY not in masked
    assert "AIza" not in masked
    assert masking.REDACTED in masked


def test_github_fine_grained_token_with_underscores_is_redacted() -> None:
    masked = masking.mask_secrets(f"token {FAKE_GITHUB_FINE_GRAINED} end")
    assert FAKE_GITHUB_FINE_GRAINED not in masked
    assert "github_pat_" not in masked
    assert masking.REDACTED in masked


def test_pem_private_key_header_without_block_is_redacted() -> None:
    header = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
    masked = masking.mask_secrets(f"leaked header {header} follows")
    assert header not in masked
    assert "BEGIN" not in masked
    assert masking.REDACTED in masked


def _fake_pem(label: str, body: str) -> str:
    begin = "-----BEGIN " + label + "-----"
    end = "-----END " + label + "-----"
    return begin + "\n" + body + "\n" + end


@pytest.mark.parametrize(
    "block",
    [
        _fake_pem("RSA PRIVATE KEY", "MIIEowIBAAKCAQEA"),
        _fake_pem("PRIVATE KEY", "MIIBVQIBADANBg").replace("\n", "\r\n"),
        _fake_pem("EC PRIVATE KEY", "MHcCAQEE"),
    ],
)
def test_pem_private_key_blocks_are_redacted(block: str) -> None:
    masked = masking.mask_secrets(f"before\n{block}\nafter")
    assert "MII" not in masked
    assert "MHc" not in masked
    assert "BEGIN" not in masked
    assert "END" not in masked
    assert "before" in masked
    assert "after" in masked
    assert masking.REDACTED in masked


def test_url_credentials_are_redacted() -> None:
    password = "s3cr3t-" + "pass"
    text = f"postgres://dbuser:{password}@db.internal:5432/app?ssl=true"
    masked = masking.mask_secrets(text)
    assert password not in masked
    assert "dbuser" not in masked
    assert masked == "postgres://[REDACTED]@db.internal:5432/app?ssl=true"


@pytest.mark.parametrize(
    ("line", "secret"),
    [
        ('DB_PASSWORD = "hunter2-secret-value"', "hunter2-secret-value"),
        ("password='supersecret'", "supersecret"),
        ('connect(password="hunter2")', "hunter2"),
        ('{"password": "hunter2", "name": "ok"}', "hunter2"),
        ('{"api_key": "abc123-value"}', "abc123-value"),
        ('API_KEY="abcdef123456"', "abcdef123456"),
        ('TOKEN: str = "tok-value-123"', "tok-value-123"),
        ('access_key = "AKkeyvalue"', "AKkeyvalue"),
        ('PRIVATE_KEY = "private-data"', "private-data"),
        ('AUTH_KEY = "auth-data"', "auth-data"),
        ('settings = dict(secret="xyz-secret")', "xyz-secret"),
        ("SMTP_PASSWORD=xxxxxxxx", "xxxxxxxx"),
    ],
)
def test_secret_assignments_are_redacted(line: str, secret: str) -> None:
    masked = masking.mask_secrets(line)
    assert secret not in masked
    assert masking.REDACTED in masked


def test_normal_code_is_not_destroyed() -> None:
    samples = [
        'password = os.getenv("DB_PASSWORD")',
        "token = make_token(user_id)",
        "token_count = 3",
        'print("hello world")',
        'if password == "literal-comparison":',
        'url = "https://example.com/path"',
        'message = "this mentions password but is not an assignment"',
        'task_live_status = "enabled"',
        'disk-this-is-a-long-name-123 = "worker"',
        'username = "AIza"',
        'note = "mentions sk_live_ without a key suffix"',
        "request = requests.get(url, verify=False, timeout=5)",
        'cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))',
    ]
    for sample in samples:
        assert masking.mask_secrets(sample) == sample


@pytest.mark.parametrize(
    "secret",
    [
        FAKE_STRIPE_LIVE,
        FAKE_GOOGLE_API_KEY,
        FAKE_GITHUB_FINE_GRAINED,
        FAKE_SLACK_USER,
        "xoxs-" + "1234567890-" + "abcdef",
    ],
)
def test_new_shapes_in_assignments_are_redacted(secret: str) -> None:
    lines = [
        f'STRIPE_SECRET_KEY = "{secret}"',
        f'api_key="{secret}"',
        f'connect(api_key="{secret}")',
        f'{{"token": "{secret}", "name": "demo"}}',
    ]
    for line in lines:
        masked = masking.mask_secrets(line)
        assert secret not in masked
        assert masking.REDACTED in masked


def test_uppercase_env_assignments_are_redacted() -> None:
    for key in ("API_KEY", "ACCESS_TOKEN", "AUTH_SECRET", "DB_PASSWORD"):
        value = "abc123XYZ-value"
        masked = masking.mask_secrets(f"{key}={value}")
        assert value not in masked
        assert masked.startswith(f"{key}={masking.REDACTED}")


def test_mask_line_redacts_new_shapes_and_strips_controls() -> None:
    line = f"\x1b[31m{FAKE_STRIPE_LIVE}\x1b[0m\n{FAKE_GOOGLE_API_KEY}"
    masked = masking.mask_line(line)
    assert FAKE_STRIPE_LIVE not in masked
    assert FAKE_GOOGLE_API_KEY not in masked
    assert "\x1b" not in masked
    assert "\n" not in masked
    assert len(masked) <= 200
    assert masking.REDACTED in masked


def test_mask_line_is_single_line_and_bounded() -> None:
    out = masking.mask_line("a\n" + "x" * 500 + "\x1b[31m", max_len=50)
    assert len(out) <= 50
    assert out.endswith("…")
    assert "\n" not in out
    assert "\x1b" not in out


def test_mask_path_strips_controls_and_masks_secrets() -> None:
    path = f"/home/user/{DEMO_AWS_VALUE}/ghp_{'a' * 36}/app.py\x1b[0m"
    masked = masking.mask_path(path)
    assert DEMO_AWS_VALUE not in masked
    assert "ghp_" not in masked
    assert "\x1b" not in masked
    assert masked.startswith("/home/user/")
    assert masked.endswith("/app.py")
    assert "/" in masked

    secret_path = masking.mask_path(f"secrets/{DEMO_PASSWORD_VALUE}/x.py")
    assert DEMO_PASSWORD_VALUE not in secret_path
    assert masking.REDACTED in secret_path


@pytest.mark.parametrize(
    "secret",
    [
        FAKE_STRIPE_LIVE,
        FAKE_GOOGLE_API_KEY,
        FAKE_GITHUB_FINE_GRAINED,
        "xoxs-" + "1234567890-" + "abcdef",
        DEMO_AWS_VALUE,
    ],
)
def test_mask_path_redacts_new_shapes_with_path_delimiters(secret: str) -> None:
    paths = [
        f"config/secrets/{secret}/app.py",
        f"config\\secrets\\backup_{secret}.py",
        f"data/{secret}-backup/config.py",
        f"/home/user/.cache/{secret}/settings.py",
    ]
    for path in paths:
        masked = masking.mask_path(path)
        assert secret not in masked
        assert masking.REDACTED in masked
        assert "\n" not in masked


def test_mask_path_masks_secret_assignment_in_filename() -> None:
    path = masking.mask_path("secrets/" + "DB_PASSWORD=" + "hunter2" + "/app.py")
    assert "hunter2" not in path
    assert f"DB_PASSWORD={masking.REDACTED}" in path
    assert path.startswith("secrets/")
    assert path.endswith("/app.py")
