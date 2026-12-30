"""Regression tests for placeholder and empty-function detection."""

from __future__ import annotations

import pytest

from vibecheck.checks.placeholders import PlaceholdersCheck


def _write(root, name, text):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_protocol_stub_methods_are_not_empty_functions(tmp_path):
    _write(
        tmp_path,
        "contracts.py",
        "from typing import Protocol, TypeVar\n"
        "T = TypeVar('T')\n"
        "class Store(Protocol[T]):\n"
        "    def get(self, key: str) -> T: ...\n",
    )

    assert PlaceholdersCheck().run(tmp_path) == []


def test_abstract_method_stubs_are_not_empty_functions(tmp_path):
    _write(
        tmp_path,
        "contracts.py",
        "import abc\n"
        "from abc import abstractmethod\n"
        "class Base:\n"
        "    @abstractmethod\n"
        "    def first(self) -> None: ...\n"
        "    @abc.abstractmethod\n"
        "    def second(self) -> None:\n"
        "        pass\n",
    )

    assert PlaceholdersCheck().run(tmp_path) == []


@pytest.mark.parametrize(
    "decorator",
    [
        "@click.command()",
        "@click.command",
        "@app.command",
        "@app.command()",
        "@click.group()",
    ],
)
def test_click_command_callbacks_with_docstrings_are_not_empty_functions(
    tmp_path, decorator
):
    _write(
        tmp_path,
        "cli.py",
        "import click\n"
        f"{decorator}\n"
        "def main():\n"
        '    """Run the application."""\n',
    )

    assert PlaceholdersCheck().run(tmp_path) == []


def test_docstring_only_regular_function_is_still_an_empty_function(tmp_path):
    _write(
        tmp_path,
        "app.py",
        "def unfinished():\n"
        '    """Describe the function, but do not do the work."""\n',
    )

    findings = PlaceholdersCheck().run(tmp_path)

    assert [finding.rule for finding in findings] == ["empty-function"]
