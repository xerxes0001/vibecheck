"""Integration fixture spanning API, data, environment, and external layers."""

import os
import sqlite3

from fastapi import Depends, FastAPI

from service import fetch_profile

app = FastAPI()


def require_user(token: str = ""):
    return bool(token)


@app.get("/api/orders")
def list_orders(user=Depends(require_user)):
    connection = sqlite3.connect(os.getenv("DATABASE_URL", "sqlite:///orders.db"))
    rows = connection.execute("SELECT id FROM orders LIMIT 10").fetchall()
    return {"orders": rows, "profile": fetch_profile()}
