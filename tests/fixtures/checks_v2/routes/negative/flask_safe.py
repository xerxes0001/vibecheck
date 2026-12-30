from flask import Flask
from flask_login import login_required

app = Flask(__name__)

@app.post("/items")
@rate_limit("10/minute")
@login_required
def create_item():
    return create()
