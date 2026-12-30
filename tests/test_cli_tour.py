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
    assert all("imports" not in step for step in steps)
    assert [(s["file"], s["imported_by"]) for s in steps] == [
        ("main.py", None), ("left.py", "main.py"), ("right.py", "main.py"),
        ("shared.py", "left.py"),
    ]
    short = runner.invoke(main, [*args, "--limit", "2"])
    assert short.exit_code == 0
    assert "Imported by main.py" in short.output
    assert "right.py" not in short.output


def test_reverse_tour_follows_importers_once_and_reports_their_lines(tmp_path):
    for name, text in {
        "main.py": "import right\nimport left\n",
        "left.py": "# first importer\n\nimport shared\n",
        "right.py": "import shared\n",
        "shared.py": "import main\nimport leaf\n",
        "leaf.py": "answer = 42\n",
    }.items():
        (tmp_path / name).write_text(text)
    args = ["tour", str(tmp_path), "--start", "shared.py", "--reverse"]
    runner = CliRunner()
    result = runner.invoke(main, [*args, "--json"])
    assert result.exit_code == 0, result.output
    steps = json.loads(result.output)["steps"]
    assert all(step["imported_by"] is None for step in steps)
    assert [(s["file"], s["imports"], s["import_line"]) for s in steps] == [
        ("shared.py", None, None), ("left.py", "shared.py", 3),
        ("right.py", "shared.py", 1), ("main.py", "left.py", 2),
    ]
    short = runner.invoke(main, [*args, "--limit", "2"])
    assert short.exit_code == 0, short.output
    assert "Reverse import tour" in short.output
    assert "left.py:3 imports shared.py" in short.output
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


def test_tour_short_names_preserve_full_paths_and_import_lines(tmp_path):
    source = tmp_path / "src" / "feature"
    source.mkdir(parents=True)
    (source / "view.js").write_text("// UI\nimport { x } from './data.js';\n")
    (source / "data.js").write_text("export const x = 1;\n")
    (tmp_path / "src" / "data.js").write_text("export const x = 2;\n")
    args = ["tour", str(tmp_path), "--json", "--start", "view.js", "--to"]
    runner = CliRunner()
    ambiguous = runner.invoke(main, [*args, "data.js"])
    assert ambiguous.exit_code == 2 and "--to matches 2 files" in ambiguous.output
    assert ambiguous.output.index("src/data.js") < ambiguous.output.index("src/feature/data.js")
    result = runner.invoke(main, [*args, r"feature\data.js"])
    assert result.exit_code == 0, result.output
    steps = json.loads(result.output)["steps"]
    assert [(s["file"], s["import_line"]) for s in steps] == [
        ("src/feature/view.js", None), ("src/feature/data.js", 2),
    ]


def test_tour_prefers_exact_paths_and_respects_explicit_root(tmp_path):
    (tmp_path / "nested").mkdir()
    for name in ("app.py", "nested/app.py", "nested/other.py"):
        (tmp_path / name).write_text("answer = 42\n")
    args = ["tour", str(tmp_path), "--json", "--start"]
    runner = CliRunner()
    result = runner.invoke(main, [*args, "app.py"])
    assert json.loads(result.output)["steps"][0]["file"] == "app.py"
    for invalid in ("./other.py", "ther.py", "../other.py", "/other.py", r"C:\other.py"):
        result = runner.invoke(main, [*args, invalid])
        assert result.exit_code == 2 and "--start must match" in result.output


def test_tour_warns_when_index_is_incomplete(tmp_path):
    (tmp_path / "bad.py").write_bytes(b"\x00" * 100)
    result = CliRunner().invoke(main, ["tour", str(tmp_path), "--json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["incomplete"] and payload["warnings"]


def test_targeted_tour_prefers_shortest_route_and_points_to_import_lines(tmp_path):
    for name, text in {
        "main.py": "import alpha\nimport zeta\nimport beta\n",
        "alpha.py": "import main\nimport middle\n",
        "middle.py": "import end\n",
        "beta.py": "# preferred on ties\nimport end\n",
        "zeta.py": "import end\n",
        "end.py": "value = 1\n",
    }.items():
        (tmp_path / name).write_text(text)
    args = ["tour", str(tmp_path), "--start", "main.py", "--to", "end.py"]
    runner = CliRunner()
    result = runner.invoke(main, [*args, "--json"])
    assert result.exit_code == 0, result.output
    assert [(s["file"], s["imported_by"], s["import_line"]) for s in json.loads(result.output)["steps"]] == [
        ("main.py", None, None), ("beta.py", "main.py", 3), ("end.py", "beta.py", 2),
    ]
    text = runner.invoke(main, args)
    assert "2 hops" in text.output and "Imported by beta.py:2" in text.output
    short = runner.invoke(main, [*args, "--limit", "2"])
    assert short.exit_code == 2 and "needs 3 stops" in short.output

    reverse = ["tour", str(tmp_path), "--reverse", "--start", "end.py", "--to", "main.py"]
    result = runner.invoke(main, [*reverse, "--json"])
    assert result.exit_code == 0, result.output
    steps = json.loads(result.output)["steps"]
    assert [(s["file"], s["imports"], s["import_line"]) for s in steps] == [
        ("end.py", None, None), ("beta.py", "end.py", 2), ("main.py", "beta.py", 3),
    ]
    text = runner.invoke(main, reverse)
    assert "Shortest reverse import path · 2 hops" in text.output
    assert "main.py:3 imports beta.py" in text.output
    short = runner.invoke(main, [*reverse, "--limit", "2"])
    assert short.exit_code == 2 and "needs 3 stops" in short.output


def test_destination_only_tour_chooses_nearest_entry_then_breaks_ties_by_path(tmp_path):
    for name, source in {
        "app.py": "import helper\n",
        "helper.py": "import app\nimport shared\n",
        "server.py": "import shared\n",
        "main.py": "# equally close to shared\nimport shared\n",
        "shared.py": "value = 1\n",
    }.items():
        (tmp_path / name).write_text(source)
    runner = CliRunner()
    args = ["tour", str(tmp_path), "--to", "shared.py"]
    auto = runner.invoke(main, [*args, "--json"])
    assert auto.exit_code == 0, auto.output
    steps = json.loads(auto.output)["steps"]
    assert [(s["file"], s["imported_by"], s["import_line"]) for s in steps] == [
        ("main.py", None, None), ("shared.py", "main.py", 2),
    ]
    explicit = runner.invoke(main, [*args, "--start", "main.py", "--json"])
    assert auto.output == explicit.output
    longer = runner.invoke(main, [*args, "--start", "app.py", "--json"])
    assert [s["file"] for s in json.loads(longer.output)["steps"]] == [
        "app.py", "helper.py", "shared.py",
    ]
    short = runner.invoke(main, [*args, "--limit", "1"])
    assert short.exit_code == 2 and "needs 2 stops" in short.output
    same = runner.invoke(main, ["tour", str(tmp_path), "--to", "server.py"])
    assert same.exit_code == 0 and "0 hops from nearest entry point" in same.output


def test_destination_only_tour_respects_script_entries_and_unreachable_files(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[project.scripts]\nlaunch = "launcher:run"\n')
    (tmp_path / "launcher.py").write_text("import feature\ndef run(): pass\n")
    (tmp_path / "feature.py").write_text("value = 1\n")
    (tmp_path / "other.py").write_text("import launcher\n")
    runner = CliRunner()
    args = ["tour", str(tmp_path), "--to"]
    result = runner.invoke(main, [*args, "feature.py"])
    assert result.exit_code == 0 and "Imported by launcher.py:1" in result.output
    unreachable = runner.invoke(main, [*args, "other.py"])
    assert unreachable.exit_code == 2 and "No indexed import path" in unreachable.output
    assert "--start FILE" in unreachable.output


def test_targeted_tour_handles_long_paths_and_direction(tmp_path):
    for i in range(7):
        (tmp_path / f"part{i}.py").write_text(f"import part{i + 1}\n" if i < 6 else "x = 0\n")
    runner = CliRunner()
    args = ["tour", str(tmp_path), "--json"]
    result = runner.invoke(main, [*args, "--start", "part0.py", "--to", "part6.py"])
    assert len(json.loads(result.output)["steps"]) == 7
    same = runner.invoke(main, [*args, "--start", "part0.py", "--to", "part0.py"])
    assert len(json.loads(same.output)["steps"]) == 1
    reverse = runner.invoke(main, [*args, "--start", "part6.py", "--to", "part0.py"])
    assert reverse.exit_code == 2 and "no directed import path" in reverse.output
    backward = [*args, "--reverse", "--start", "part6.py"]
    assert len(json.loads(runner.invoke(main, backward).output)["steps"]) == 5
    full = runner.invoke(main, [*backward, "--to", "part0.py"])
    assert len(json.loads(full.output)["steps"]) == 7
    wrong = runner.invoke(main, [*args, "--reverse", "--start", "part0.py", "--to", "part6.py"])
    assert wrong.exit_code == 2 and "no directed import path" in wrong.output
    missing = runner.invoke(main, [*args, "--to", "part0.py"])
    assert missing.exit_code == 2 and "--to requires --start" in missing.output


@pytest.mark.parametrize(("flags", "message"), [
    ([], "--reverse requires --start FILE"),
    (["--to", "main.py"], "--reverse requires --start FILE"),
    (["--start", "missing.py"], "--start must match"),
    (["--start", "main.py", "--to", "missing.py"], "--to must match"),
    (["--start", "main.py", "--limit", "0"], "--limit"),
    (["--start", "main.py", "--limit", "51"], "--limit"),
])
def test_reverse_tour_rejects_invalid_options(tmp_path, flags, message):
    (tmp_path / "main.py").write_text("x = 1\n")
    result = CliRunner().invoke(main, ["tour", str(tmp_path), "--reverse", *flags])
    assert result.exit_code == 2 and message in result.output
