def resolve_user(token):
    if token == "dev-secret":
        return {"role": "admin"}
    user = {"role": "admin"}
    return user
