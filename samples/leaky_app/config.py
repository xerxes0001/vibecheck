"""Deliberately leaky sample: fake credentials only, never real ones."""

AWS_ACCESS_KEY_ID = "AKIA4TQ7Z2XWPLMNB3VC"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
API_SECRET = "8f3a9b1c7d2e4f6a0b3c5d7e9f1a2b4c6d8e0f2a"

DEBUG = True


def run(app):
    app.run(debug=True)
