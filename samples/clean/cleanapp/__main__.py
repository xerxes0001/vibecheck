"""Command-line entry point for the clean VibeCheck sample."""

import sqlite3

from cleanapp.pricing import format_price
from cleanapp.store import add_user, find_user_email, init_db


def main() -> None:
    """Run a small in-memory demonstration of the clean sample."""
    connection = sqlite3.connect(":memory:")
    init_db(connection)
    add_user(connection, "demo", "demo@example.com")
    email = find_user_email(connection, "demo")
    print(f"Found {email}; sample price {format_price(1250)}")
    connection.close()


if __name__ == "__main__":
    main()
