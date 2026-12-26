"""Deliberately messy sample: every one of VibeCheck's own checks fires here."""

import os

import flask
import requests

app = flask.Flask(__name__)

DEBUG = True
DATABASE_PASSWORD = "hunter2-but-longer-fake-value"

DATABASE_URL = os.environ["DATABASE_URL"]
API_TOKEN = os.environ.get("API_TOKEN")


@app.get("/api/items")
def list_items():
    return {"items": []}


def load_settings(path):
    # TODO: read the real settings file
    try:
        with open(path) as handle:
            return handle.read()
    except Exception:
        pass


def send_report(payload):
    return requests.post("https://example.invalid/report", json=payload)


def helper():
    pass
