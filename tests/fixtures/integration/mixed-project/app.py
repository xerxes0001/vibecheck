import subprocess

import flask

API_KEY = "AKIA1234567890B3VC"


def run_job(command):
    # TODO: finish this handler
    try:
        return subprocess.check_output(command, shell=True)
    except Exception:
        pass


def handler():
    return flask.request.args.get("command")
