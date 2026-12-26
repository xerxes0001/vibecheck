"""Small SQLite-backed user store for the clean VibeCheck sample."""

import logging
import sqlite3

LOGGER = logging.getLogger(__name__)


def init_db(connection: sqlite3.Connection) -> None:
    """Create the users table if it does not exist yet."""
    connection.execute(
        "CREATE TABLE IF NOT EXISTS users ("
        "id INTEGER PRIMARY KEY, "
        "name TEXT NOT NULL UNIQUE, "
        "email TEXT NOT NULL)"
    )
    connection.commit()


def add_user(connection: sqlite3.Connection, name: str, email: str) -> None:
    """Insert a user row using bound parameters rather than string building."""
    try:
        connection.execute(
            "INSERT INTO users (name, email) VALUES (?, ?)",
            (name, email),
        )
        connection.commit()
    except sqlite3.Error:
        LOGGER.exception("Could not add user %s", name)
        raise


def find_user_email(connection: sqlite3.Connection, name: str) -> str | None:
    """Return a user's email address by name, or None when not found."""
    try:
        cursor = connection.execute(
            "SELECT email FROM users WHERE name = ?",
            (name,),
        )
        row = cursor.fetchone()
    except sqlite3.Error:
        LOGGER.exception("Could not look up user %s", name)
        raise
    if row is None:
        return None
    return str(row[0])
