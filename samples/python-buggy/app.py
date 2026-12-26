"""Deliberately insecure VibeCheck sample. Never deploy, install or run this code."""

import logging
import os
import sqlite3
import sys  # PLANTED: PY-11

import requests
import yaml  # PLANTED: PY-03
from settings import APP_NAME, DEBUG

AWS_ACCESS_KEY_ID = "AKIAVIBETESTFAKE0001"  # PLANTED: PY-01
DB_PASSWORD = "vibecheck-demo-password-123"  # PLANTED: PY-02


def load_config(raw: str) -> dict[str, object]:
    """Parse a YAML configuration document using an undeclared dependency."""
    data = yaml.safe_load(raw)
    return data if isinstance(data, dict) else {}


def find_user(username: str) -> list[tuple[int, str]]:
    """Look up a user by name (deliberately vulnerable to SQL injection)."""
    connection = sqlite3.connect(":memory:")
    cursor = connection.cursor()
    cursor.execute(
        "SELECT id, email FROM users WHERE username = '" + username + "'"  # PLANTED: PY-04
    )
    return cursor.fetchall()


def count_active(users: list[str]) -> int:
    """Count active users (deliberately references an undefined name)."""
    return len(activ_users)  # PLANTED: PY-10


def send_digest(recipients: list[str], url: str) -> None:
    """Send a digest to recipients (deliberately swallows all errors)."""
    for recipient in recipients:
        try:
            requests.post(url, data={"to": recipient}, timeout=5)
        except Exception:  # PLANTED: PY-05
            pass


def send_welcome_email(address: str) -> bool:  # PLANTED: PY-13
    """Send a welcome email to a new user."""
    pass


def report_usage(url: str) -> None:
    """Report usage data (deliberately disables TLS verification)."""
    requests.get(url, verify=False, timeout=5)  # PLANTED: PY-12


def notify_admin() -> bool:
    """Notify an administrator about important events."""
    # TODO: replace this with the real notification logic  # PLANTED: PY-07
    return bool(APP_NAME)


def smtp_settings() -> dict[str, str | None]:
    """Read SMTP settings from the environment."""
    return {"password": os.environ.get("SMTP_PASSWORD")}  # PLANTED: PY-08


def main() -> None:
    """Run the sample entry point."""
    logging.basicConfig(level=logging.DEBUG if DEBUG else logging.INFO)
    logging.info("Starting %s", APP_NAME)
    print(find_user("demo"))
    send_digest([], "https://example.invalid/digest")
    report_usage("https://example.invalid/usage")
    notify_admin()


if __name__ == "__main__":
    main()
