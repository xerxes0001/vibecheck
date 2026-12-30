"""Shared CLI helpers, configuration, and output plumbing."""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import os
import re
import sys
from collections.abc import Callable
from pathlib import Path
from typing import NoReturn, TypeVar

import click
from rich.console import Console

from vibecheck.config import ConfigError, ScanOverrides, VibeCheckConfig, load_config
from vibecheck.models import FindingCategory, Severity
from vibecheck.redaction import redact_text

SEVERITY_RANK = {
    Severity.FIX_NOW: 3,
    Severity.FIX_SOON: 2,
    Severity.MINOR: 1,
}
_FAIL_ON_CHOICES = ["fix_now", "fix_soon", "minor", "none"]
_CATEGORY_CHOICES = [item.value for item in FindingCategory]


_ERROR_LIMIT = 400

_T = TypeVar("_T")


class _RedactingPath(click.Path):
    """Click path type that masks credential-shaped values in error text."""

    def fail(self, message: str, param=None, ctx=None) -> NoReturn:
        super().fail(
            redact_text(message)[:_ERROR_LIMIT],
            param=param,
            ctx=ctx,
        )


def _existing_path() -> click.Path:
    return _RedactingPath(exists=True, path_type=Path)


def _fail(message: str) -> NoReturn:
    click.echo(f"Error: {redact_text(message)[:_ERROR_LIMIT]}", err=True)
    raise click.exceptions.Exit(2)


def _usage(message: str) -> NoReturn:
    raise click.UsageError(redact_text(message)[:_ERROR_LIMIT])


def _cli_boundary(action: Callable[[], _T], *, failure: str) -> _T:
    """Run a CLI service call and map failures to exit status 2."""
    try:
        return action()
    except KeyboardInterrupt:
        raise click.exceptions.Exit(2) from None
    except Exception as error:  # noqa: BLE001 - reviewed CLI exit-2 boundary
        _fail(f"{failure}: {error}")


def _is_inside(candidate: Path, folder: Path) -> bool:
    """True when *candidate* sits inside *folder* (after resolving links)."""
    try:
        candidate.resolve().relative_to(folder.resolve())
    except (ValueError, OSError):
        return False
    return True


def _with_cli_source(sources: tuple[str, ...]) -> tuple[str, ...]:
    if "cli" in sources:
        return sources
    return ("cli", *sources)


def _config_root(target: Path) -> Path:
    return target if target.is_dir() else target.parent


_CI_ENV_VARS = (
    "CI",
    "GITHUB_ACTIONS",
    "GITLAB_CI",
    "BUILDKITE",
    "CIRCLECI",
    "JENKINS_URL",
    "TEAMCITY_VERSION",
)


def _ci_environment() -> bool:
    for name in _CI_ENV_VARS:
        value = os.environ.get(name)
        if value is None:
            continue
        if name == "CI":
            if value.strip().lower() not in {"", "0", "false", "no", "off"}:
                return True
        elif value.strip():
            return True
    return False


def _is_interactive_tty(stream: object | None = None) -> bool:
    if _ci_environment():
        return False
    target = sys.stdout if stream is None else stream
    isatty = getattr(target, "isatty", None)
    if not callable(isatty):
        return False
    try:
        return bool(isatty())
    except (OSError, ValueError):
        return False


def _temp_html_path(target: Path) -> Path:
    from vibecheck import cli as cli_module
    root = _config_root(target).resolve()
    digest = hashlib.sha256(str(root).encode("utf-8")).hexdigest()[:12]
    slug = re.sub(r"[^A-Za-z0-9_-]+", "-", root.name or "scan").strip("-_")
    filename = f"vibecheck-{slug or 'scan'}-{digest}.html"
    candidates = [Path(cli_module.tempfile.gettempdir())]
    runtime_dir = os.environ.get("XDG_RUNTIME_DIR")
    if runtime_dir:
        candidates.append(Path(runtime_dir))
    for base in candidates:
        candidate = (base / filename).resolve()
        if not cli_module._is_inside(candidate, root):
            return candidate
    _fail("could not find a temporary directory outside the scanned target")


def _open_report(path: Path) -> None:
    from vibecheck import cli as cli_module
    if not cli_module._is_interactive_tty():
        return
    import webbrowser

    try:
        webbrowser.open(path.resolve().as_uri())
    except (OSError, webbrowser.Error) as error:
        click.echo(
            f"warning: could not open browser: {redact_text(str(error))}",
            err=True,
        )


def _finalize_html_outputs(
    *,
    validated: dict[str, str | Path],
    generated_html: Path | None,
    open_report: bool,
    out_path: str | None,
    machine_stdout: bool,
) -> None:
    if generated_html is not None:
        click.echo(
            f"HTML report: {redact_text(str(validated['html']))}",
            err=machine_stdout,
        )
    if open_report:
        opened = (
            validated.get("out") if out_path is not None else validated.get("html")
        )
        if isinstance(opened, Path):
            _open_report(opened)


def _build_config(
    target: Path,
    *,
    config_path: Path | None,
    offline: bool,
    fail_on: str | None,
    include: tuple[str, ...],
    exclude: tuple[str, ...],
    no_cache: bool,
    workers: int,
    runner_timeout: float,
    ai_requested: bool,
    ai_dry_run: bool,
    ai_max_files: int,
) -> VibeCheckConfig:
    fail_on_none = fail_on == "none"
    fail_on_severity = (
        Severity(fail_on) if fail_on in {"fix_now", "fix_soon", "minor"} else None
    )
    overrides = ScanOverrides(
        offline=True if offline else None,
        fail_on=fail_on_severity,
        include=include or None,
        exclude=exclude or None,
        no_cache=no_cache,
        concurrency=workers or None,
        runner_timeout_seconds=runner_timeout or None,
        ai_requested=ai_requested,
        ai_dry_run=ai_dry_run,
        ai_max_files=ai_max_files or None,
        config_path=config_path,
    )
    try:
        config = load_config(_config_root(target), overrides=overrides)
    except ConfigError as error:
        _usage(f"invalid configuration: {error}")
    if fail_on_none:
        config = dataclasses.replace(
            config,
            fail_on=None,
            sources=_with_cli_source(config.sources),
        )
    if ai_requested and config.offline and not ai_dry_run:
        _usage("--ai needs network access; use --ai-dry-run when scanning offline")
    return config


def _validate_outputs(
    outputs: dict[str, str | None], target: Path
) -> dict[str, str | Path]:
    from vibecheck import cli as cli_module
    selected = {key: value for key, value in outputs.items() if value is not None}
    stdout_targets = [key for key, value in selected.items() if value == "-"]
    if len(stdout_targets) > 1:
        _usage("only one of --json, --sarif, or --prompt-bundle may write to stdout")
    if selected.get("out") == "-":
        _usage("--out must be a file path")

    target_folder = target if target.is_dir() else target.parent
    validated: dict[str, str | Path] = {}
    for key, value in selected.items():
        if value is None:
            continue
        if value == "-":
            validated[key] = "-"
            continue
        raw_path = Path(value).expanduser()
        resolved = raw_path.resolve()
        if resolved.exists() and resolved.is_dir():
            _usage(f"output path is a directory: {raw_path}")
        if not resolved.parent.is_dir():
            _usage(f"output directory does not exist: {resolved.parent}")
        if cli_module._is_inside(resolved, target_folder):
            click.echo(
                redact_text(
                    f"warning: writing output inside the scanned folder: {raw_path}"
                ),
                err=True,
            )
        validated[key] = resolved
    return validated


def _write_atomic(path: Path, text: str) -> None:
    temp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        with open(temp, "x", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    except KeyboardInterrupt:
        with contextlib.suppress(OSError):
            temp.unlink()
        raise click.exceptions.Exit(2) from None
    except OSError as error:
        with contextlib.suppress(OSError):
            temp.unlink()
        _fail(f"could not write output: {error}")




























def _exit_code_for(report: object, fail_on: Severity | None) -> int:
    if fail_on is None:
        return 0
    threshold = SEVERITY_RANK[fail_on]
    for item in report.findings:  # type: ignore[attr-defined]
        status = getattr(item, "status", None)
        if status is not None and getattr(status, "value", None) == "FIXED":
            continue
        finding = getattr(item, "finding", item)
        if SEVERITY_RANK.get(finding.severity, 0) >= threshold:
            return 1
    return 0




def _render_summary(report: object, *, to_stderr: bool) -> None:
    console = Console(stderr=to_stderr, highlight=False, markup=False)
    summary = report.summary  # type: ignore[attr-defined]
    readiness = report.readiness  # type: ignore[attr-defined]
    console.print(readiness.label)
    console.print(
        f"{summary.total} finding(s): {summary.fix_now} fix-now, "
        f"{summary.fix_soon} fix-soon, {summary.minor} minor"
    )
    if summary.incomplete:
        console.print("The scan is incomplete; see scanner statuses.")
    ai_status = getattr(report, "ai", None)
    if (
        ai_status is not None
        and getattr(ai_status, "dry_run", False)
        and getattr(ai_status, "reason", "")
    ):
        console.print(ai_status.reason)

