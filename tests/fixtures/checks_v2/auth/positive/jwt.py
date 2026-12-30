import jwt

unsafe_options = jwt.decode(token, options={"verify_signature": False})
unsigned = jwt.decode(token, algorithms=["none"])
