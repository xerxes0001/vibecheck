import os

import openai


def load_user():
    key = os.getenv("OPENAI_API_KEY")
    openai.responses.create(input="hello", timeout=30)
    return key
