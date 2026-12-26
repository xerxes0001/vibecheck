"""Configuration for the clean VibeCheck sample."""

import os

DEBUG = False
LOG_LEVEL: str = os.environ.get("LOG_LEVEL", "info")
APP_PORT: int = int(os.environ.get("APP_PORT", "8000"))
