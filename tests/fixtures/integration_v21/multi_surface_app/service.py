"""External-service helper for the v2.1 integration fixture."""

import os

import httpx
import openai


def fetch_profile():
    api_key = os.getenv("PROFILE_API_KEY")
    httpx.get("https://profiles.example.com/profile", timeout=5)
    openai.responses.create(input="ping", timeout=10)
    return api_key
