"""Tests for vibecheck.detect."""

from __future__ import annotations

from vibecheck.detect import detect


def test_detect_empty_dir(tmp_path):
    result = detect(tmp_path)
    assert result == {"languages": [], "frameworks": [], "package_files": []}


def test_detect_python_dir(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\ndependencies = ["fastapi>=0.110", "Flask"]\n',
        encoding="utf-8",
    )
    (tmp_path / "requirements.txt").write_text("Django==5.0\nrequests\n", encoding="utf-8")

    result = detect(tmp_path)

    assert result["languages"] == ["python"]
    assert result["frameworks"] == ["django", "flask", "fastapi"]
    assert result["package_files"] == ["pyproject.toml", "requirements.txt"]


def test_detect_javascript_dir(tmp_path):
    (tmp_path / "package.json").write_text(
        '{\n  "dependencies": {\n    "react": "^18.0.0",\n    "next": "^14.0.0",\n'
        '    "express": "^4.0.0"\n  }\n}\n',
        encoding="utf-8",
    )

    result = detect(tmp_path)

    assert result["languages"] == ["javascript"]
    assert result["frameworks"] == ["react", "next", "express"]
    assert result["package_files"] == ["package.json"]
