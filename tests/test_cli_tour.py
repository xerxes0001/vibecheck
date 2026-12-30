import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from vibecheck.cli import main


def test_ranked_tour_is_offline_read_only_and_defaults_to_cwd(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    Path("pyproject.toml").write_text('[project.scripts]\nhello = "hello:main"\n')
    Path("hello.py").write_text("import common\ndef main(): return common.answer\n")
    Path("common.py").write_text("raise RuntimeError('not imported')\nanswer = 42\n")
    before = set(tmp_path.iterdir())

    def forbidden(*args, **kwargs):
        pytest.fail("a tour must not connect or start a subprocess")

    monkeypatch.setattr("socket.socket.connect", forbidden)
    monkeypatch.setattr("subprocess.Popen", forbidden)
    result = CliRunner().invoke(main, ["tour", "--limit", "1", "--json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert not payload["incomplete"]
    assert [(s["file"], s["symbol"]) for s in payload["steps"]] == [("hello.py", "main")]
    assert set(tmp_path.iterdir()) == before


def test_import_tour_reports_nearest_parent_and_stops_at_cycles(tmp_path):
    for name, text in {
        "main.py": "import right\nimport left\n",
        "left.py": "import shared\n",
        "right.py": "import shared\n",
        "shared.py": "import main\n",
        "unrelated.py": "answer = 42\n",
    }.items():
        (tmp_path / name).write_text(text)
    args = ["tour", str(tmp_path), "--start", "./main.py"]
    runner = CliRunner()
    result = runner.invoke(main, [*args, "--json"])
    assert result.exit_code == 0, result.output
    steps = json.loads(result.output)["steps"]
    assert [(s["file"], s["imported_by"]) for s in steps] == [
        ("main.py", None), ("left.py", "main.py"), ("right.py", "main.py"),
        ("shared.py", "left.py"),
    ]
    short = runner.invoke(main, [*args, "--limit", "2"])
    assert short.exit_code == 0
    assert "Imported by main.py" in short.output
    assert "right.py" not in short.output


def test_tour_honors_ignore_and_rejects_unknown_start(tmp_path):
    (tmp_path / ".vibecheckignore").write_text("hidden.py\n")
    (tmp_path / "hidden.py").write_text("answer = 42\n")
    runner = CliRunner()
    empty = runner.invoke(main, ["tour", str(tmp_path)])
    assert empty.exit_code == 0 and "No source files" in empty.output
    for name in ("hidden.py", "../missing.py", ".vibecheckignore"):
        result = runner.invoke(main, ["tour", str(tmp_path), "--start", name])
        assert result.exit_code == 2 and "indexed source file" in result.output


def test_tour_warns_when_index_is_incomplete(tmp_path):
    (tmp_path / "bad.py").write_bytes(b"\x00" * 100)
    result = CliRunner().invoke(main, ["tour", str(tmp_path), "--json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["incomplete"] and payload["warnings"]
