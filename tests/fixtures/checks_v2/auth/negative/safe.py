import os
import jwt


def safe_user(token, response):
    if token == os.environ.get("APP_TOKEN"):
        return None
    response.set_cookie(
        "session",
        "value",
        httponly=True,
        secure=True,
        samesite="lax",
    )
    return jwt.decode(token, options={"verify_signature": True}, algorithms=["RS256"])
