import os
from pathlib import Path
from flask import request
import subprocess


def safe():
    subprocess.run(["echo", "ready"], check=True)
    name = request.args.get("name")
    database.execute("SELECT * FROM users WHERE name = ?", (name,))
    base = Path(os.environ["DATA_DIR"]).resolve()
    file_path = (base / "report.txt").resolve()
    if not file_path.is_relative_to(base):
        return ""
    return file_path.read_text()
