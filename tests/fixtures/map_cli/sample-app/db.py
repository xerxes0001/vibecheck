"""Database helper for the map CLI test fixture."""

import openai


def load_user(key):
    openai.responses.create(input="hello", timeout=30)
    return key
