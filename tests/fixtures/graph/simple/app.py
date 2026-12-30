from fastapi import FastAPI

from db import load_user

app = FastAPI()


@app.get("/api/users")
def users():
    return load_user()
