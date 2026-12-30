from __future__ import annotations

import os
from urllib.request import urlopen


def fetch_status(token: str, timeout: float) -> str:
    endpoint = os.getenv("STATUS_ENDPOINT", "https://status.example.invalid")
    request = f"{endpoint}?token={token}"
    with urlopen(request, timeout=timeout) as response:
        return response.read().decode("utf-8")
