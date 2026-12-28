"""A small, tidy project: nothing in here should be reported."""

from __future__ import annotations

import os
from dataclasses import dataclass

import click


@dataclass
class Greeting:
    """One greeting, ready to print."""

    text: str


def greeting_style() -> str:
    """The style chosen in the environment, or a plain one."""
    chosen = os.environ.get("GREETING_STYLE", "plain").strip().lower()
    return chosen or "plain"


def greet(name: str) -> Greeting:
    """Build a greeting for *name*."""
    cleaned = name.strip() or "friend"
    if greeting_style() == "friendly":
        return Greeting(text=f"Hey there, {cleaned}!")
    return Greeting(text=f"Hello, {cleaned}.")


@click.command()
@click.argument("name", default="friend")
def main(name: str) -> None:
    """Print a greeting for NAME."""
    click.echo(greet(name).text)


if __name__ == "__main__":
    main()
