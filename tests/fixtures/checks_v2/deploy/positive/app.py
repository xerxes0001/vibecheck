from pathlib import Path
from flask import request
import subprocess


def dangerous():
    command = request.args.get("command")
    subprocess.run(command, shell=True)
    name = request.args.get("name")
    query = f"SELECT * FROM users WHERE name = '{name}'"
    database.execute(query)
    file_path = Path("/srv/data") / request.args["file"]
    return file_path.read_text()
