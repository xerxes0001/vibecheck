"""Service helper for the offline documentation demo map."""

import os

import httpx


def fetch_profile():
    api_key = os.getenv("PROFILE_API_KEY")
    response = httpx.get(
        "https://profiles.example.com/api/profile",
        headers={"Authorization": api_key},
        timeout=10,
    )
    return response.json()
