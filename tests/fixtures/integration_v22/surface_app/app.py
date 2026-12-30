from __future__ import annotations

import os

from fastapi import FastAPI

from service import fetch_status

app = FastAPI()
LEGACY_TOKEN = "AKIA1234567890B3VC"


@app.get("/api/status")
def status():
    timeout = float(os.getenv("STATUS_TIMEOUT", "5"))
    return fetch_status(LEGACY_TOKEN, timeout)
