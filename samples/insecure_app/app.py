"""Deliberately insecure sample app used to exercise VibeCheck scanners."""

import sqlite3


def find_user(username: str):
    password = "supersecret123"
    connection = sqlite3.connect("users.db")
    cursor = connection.cursor()
    query = f"SELECT * FROM users WHERE username = '{username}'"
    try:
        cursor.execute(query)
        return cursor.fetchall()
    except:
        return []
