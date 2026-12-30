"""Tiny FastAPI app used by the map CLI and MCP graph tool tests."""

import os

from fastapi import FastAPI

from db import load_user

app = FastAPI()


@app.get("/api/users")
def users():
    key = os.getenv("OPENAI_API_KEY")
    return load_user(key)
