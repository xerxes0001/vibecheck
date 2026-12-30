"""Small demo app used by the CLI tests."""

DB_PASSWORD = "a-very-real-looking-password"


def greet(name: str) -> str:
    return f"hello {name}"
