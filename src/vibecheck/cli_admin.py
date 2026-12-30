"""Doctor, rules, and MCP command implementations."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import click

from vibecheck.cli_support import (
    _CATEGORY_CHOICES,
    _existing_path,
    _fail,
)
from vibecheck.config import ConfigError, ScanOverrides, load_config
from vibecheck.models import FindingCategory, model_to_dict
from vibecheck.rules import get_rule, list_rules


@click.command()
@click.option("--json", "json_output", is_flag=True, help="Print the complete JSON inventory.")
@click.option(
    "--compact/--full",
    default=None,
    help="Choose the text layout. Terminals under 60 columns default to compact.",
)
@click.option(
    "--config",
    "config_path",
    type=_existing_path(),
    default=None,
)
def doctor(json_output: bool, compact: bool | None, config_path: Path | None) -> None:
    """Report which external scanners are installed and what covers each gap."""
    from vibecheck.doctor import collect_doctor_report, render_doctor

    try:
        config = load_config(
            Path.cwd(),
            overrides=ScanOverrides(config_path=config_path) if config_path else None,
        )
    except ConfigError as error:
        raise click.UsageError(f"invalid configuration: {error}") from None
    report = collect_doctor_report(Path.cwd(), config)

    if json_output:
        click.echo(json.dumps(model_to_dict(report), indent=2))
        return
    width = shutil.get_terminal_size().columns
    if compact is None:
        compact = sys.stdout.isatty() and width < 60
    click.echo(render_doctor(report, compact=compact, width=width))


@click.group()
def rules() -> None:
    """List or explain canonical rules."""

@rules.command("list")
@click.option("--json", "json_output", is_flag=True, default=False)
@click.option("--category", type=click.Choice(_CATEGORY_CHOICES), default=None)
@click.option("--source", type=click.Choice(["builtin", "external", "ai"]), default=None)
def rules_list(
    json_output: bool, category: str | None, source: str | None
) -> None:
    """List the canonical rules."""
    selected = list_rules(
        category=FindingCategory(category) if category else None,
        source=source,
    )
    if json_output:
        click.echo(json.dumps([model_to_dict(item) for item in selected], indent=2))
        return
    for rule in selected:
        click.echo(f"{rule.id} — {rule.title}")

@rules.command("explain")
@click.argument("rule_id")
@click.option("--json", "json_output", is_flag=True, default=False)
def rules_explain(rule_id: str, json_output: bool) -> None:
    """Explain one canonical rule in plain English."""
    try:
        metadata = get_rule(rule_id)
    except KeyError:
        _fail(f"unknown rule: {rule_id}")
    if json_output:
        click.echo(json.dumps(model_to_dict(metadata), indent=2))
        return
    click.echo(f"{metadata.id}: {metadata.title}")
    click.echo(metadata.description)
    click.echo(f"What could happen: {metadata.what_could_happen}")
    click.echo(f"How to fix it: {metadata.remediation}")
    click.echo(
        f"Severity: {metadata.severity.value}  Confidence: {metadata.confidence.value}"
    )

@click.command()
def mcp() -> None:
    """Run the stdio MCP server."""
    try:
        from vibecheck.mcp_server import main as mcp_main  # type: ignore[import-not-found]
    except ImportError:
        _fail("the MCP server is not available in this build")
    mcp_main()
