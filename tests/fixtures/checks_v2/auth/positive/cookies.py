def issue(response):
    response.set_cookie("session_a", "value", httponly=False)
    response.set_cookie("session_b", "value", secure=False)
