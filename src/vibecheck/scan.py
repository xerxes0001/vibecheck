"""Scan orchestration for VibeCheck."""

from __future__ import annotations

import os
import shutil
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from . import masking, paths
from .detect import ProjectInfo, detect_project
from .errors import OperationalError, UsageError, VibeCheckError
from .merge import merge_outcomes
from .models import CheckKind, CheckStatus, ScanResult
from .report import write_json_report
from .runners import run_scanners
from .runners.base import RunnerOutcome

__all__ = ["ScanExecution", "run_scan"]

SCANNER_ORDER: tuple[str, ...] = (
    "ruff",
    "bandit",
    "pip-audit",
    "eslint",
    "npm-audit",
    "semgrep",
    "gitleaks",
)
_JS_PLACEHOLDER_TOOLS: tuple[str, ...] = ("eslint", "npm-audit")
_REQUIRED_RUNNER_TOOLS: tuple[str, ...] = ("ruff", "bandit", "pip-audit", "semgrep", "gitleaks")
_OWN_CHECK_IDS: tuple[str, ...] = tuple(f"own/C{index}" for index in range(1, 10))


@dataclass
class ScanExecution:
    """Result of one scan plus the output locations written."""

    result: ScanResult
    output_dir: Path | None
    json_path: Path | None


def _timestamp() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S")


def _safe_display(value: str) -> str:
    cleaned = masking.sanitize_text(masking.mask_secrets(value), max_len=200)
    return cleaned or "(unknown path)"


def _resolve_folder(folder: str | os.PathLike[str]) -> Path:
    try:
        raw = os.fspath(folder)
    except (TypeError, ValueError) as exc:
        raise UsageError("Please provide a valid folder to scan.") from exc
    if not isinstance(raw, str) or not raw.strip():
        raise UsageError("Please provide a folder to scan.")
    display = _safe_display(raw)
    candidate = Path(raw)
    try:
        resolved = candidate.resolve(strict=True)
    except FileNotFoundError as exc:
        raise UsageError(f"Folder does not exist: {display}") from exc
    except (OSError, RuntimeError, ValueError) as exc:
        raise UsageError(f"Folder could not be resolved safely: {display}") from exc
    if not resolved.is_dir():
        raise UsageError(f"Folder is not a directory: {display}")
    return resolved


def _validate_explicit_output(output: str | os.PathLike[str], root: Path) -> Path:
    try:
        raw = os.fspath(output)
    except (TypeError, ValueError) as exc:
        raise UsageError("Please provide a valid output folder.") from exc
    if not isinstance(raw, str) or not raw.strip():
        raise UsageError("Please provide a valid output folder.")
    resolved = paths.ensure_outside(raw, root)
    try:
        if resolved.exists() and not resolved.is_dir():
            raise UsageError(
                f"The output path exists and is not a folder: {_safe_display(str(resolved))}"
            )
    except OSError as exc:
        raise UsageError(
            f"Could not inspect the output folder: {_safe_display(str(resolved))}"
        ) from exc
    return resolved


def _create_sandbox(root: Path) -> Path:
    candidates: list[Path] = []
    try:
        default_temp = Path(tempfile.gettempdir())
    except (OSError, RuntimeError):
        default_temp = None
    if default_temp is not None and not paths.is_within(default_temp, root):
        candidates.append(default_temp)
    fallback = root.parent
    if not any(_same_path(fallback, candidate) for candidate in candidates):
        candidates.append(fallback)

    for base in candidates:
        if paths.is_within(base, root):
            continue
        try:
            if not base.is_dir():
                continue
            created = Path(tempfile.mkdtemp(prefix="vibecheck-sandbox-", dir=os.fspath(base)))
            resolved = created.resolve()
        except (OSError, RuntimeError, ValueError):
            continue
        if paths.is_within(resolved, root):
            shutil.rmtree(created, ignore_errors=True)
            continue
        return resolved
    raise OperationalError(
        "Could not create a temporary working folder outside the scanned project."
    )


def _same_path(left: Path, right: Path) -> bool:
    try:
        return os.path.normcase(os.fspath(left.resolve())) == os.path.normcase(
            os.fspath(right.resolve())
        )
    except (OSError, RuntimeError, ValueError):
        return left == right


def _placeholder_outcomes(project: ProjectInfo) -> list[RunnerOutcome]:
    outcomes: list[RunnerOutcome] = []
    if project.has_javascript:
        outcomes.append(
            RunnerOutcome(
                tool="eslint",
                status=CheckStatus.SKIPPED,
                reason_code="not_implemented_yet",
                reason="ESLint checking is not available in this build yet.",
            )
        )
        outcomes.append(
            RunnerOutcome(
                tool="npm-audit",
                status=CheckStatus.SKIPPED,
                reason_code="not_implemented_yet",
                reason="npm audit checking is not available in this build yet.",
            )
        )
    else:
        outcomes.append(
            RunnerOutcome(
                tool="eslint",
                status=CheckStatus.NOT_APPLICABLE,
                reason_code="no_javascript",
                reason="No JavaScript or TypeScript project files were found.",
            )
        )
        outcomes.append(
            RunnerOutcome(
                tool="npm-audit",
                status=CheckStatus.NOT_APPLICABLE,
                reason_code="no_javascript",
                reason="No JavaScript or TypeScript project files were found.",
            )
        )
    for tool in _OWN_CHECK_IDS:
        outcomes.append(
            RunnerOutcome(
                tool=tool,
                status=CheckStatus.SKIPPED,
                reason_code="not_implemented_yet",
                reason="This VibeCheck check is not available in this build yet.",
                kind=CheckKind.CHECK,
            )
        )
    return outcomes


def _missing_outcome(tool: str, *, kind: CheckKind = CheckKind.SCANNER) -> RunnerOutcome:
    return RunnerOutcome(
        tool=tool,
        status=CheckStatus.FAILED,
        reason_code="runner_error",
        reason="This check did not run before the scan finished.",
        kind=kind,
    )


def _assemble_outcomes(
    runner_outcomes: Iterable[RunnerOutcome],
    placeholders: Iterable[RunnerOutcome],
) -> list[RunnerOutcome]:
    runner_by_tool: dict[str, RunnerOutcome] = {}
    for runner_outcome in runner_outcomes:
        if (
            runner_outcome.tool in _REQUIRED_RUNNER_TOOLS
            and runner_outcome.tool not in runner_by_tool
        ):
            runner_by_tool[runner_outcome.tool] = runner_outcome

    placeholder_by_tool: dict[str, RunnerOutcome] = {}
    for placeholder in placeholders:
        if placeholder.tool in _JS_PLACEHOLDER_TOOLS or placeholder.tool in _OWN_CHECK_IDS:
            if placeholder.tool not in placeholder_by_tool:
                placeholder_by_tool[placeholder.tool] = placeholder

    assembled: list[RunnerOutcome] = []
    for tool in SCANNER_ORDER:
        selected: RunnerOutcome | None
        if tool in _REQUIRED_RUNNER_TOOLS:
            selected = runner_by_tool.get(tool)
        else:
            selected = placeholder_by_tool.get(tool)
        assembled.append(selected if selected is not None else _missing_outcome(tool))
    for tool in _OWN_CHECK_IDS:
        own_selected = placeholder_by_tool.get(tool)
        assembled.append(
            own_selected
            if own_selected is not None
            else _missing_outcome(tool, kind=CheckKind.CHECK)
        )
    return assembled


def _combine_warnings(project_warnings: Iterable[str], merge_warnings: Iterable[str]) -> list[str]:
    combined: list[str] = []
    seen: set[str] = set()
    for warning in (*project_warnings, *merge_warnings):
        cleaned = masking.sanitize_text(masking.mask_secrets(warning), max_len=500)
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            combined.append(cleaned)
    return combined


def _prepare_output_dir(output: str | os.PathLike[str] | None, root: Path) -> Path:
    try:
        if output is not None:
            resolved = paths.ensure_outside(output, root)
            if resolved.exists() and not resolved.is_dir():
                raise UsageError(
                    f"The output path exists and is not a folder: {_safe_display(str(resolved))}"
                )
            resolved.mkdir(parents=True, exist_ok=True)
            if paths.is_within(resolved, root):
                raise UsageError("Refusing to use an output folder inside the scanned project.")
            return resolved.resolve()

        if paths.is_within(root.parent, root):
            raise OperationalError(
                "Could not choose a safe output folder outside the scanned folder."
            )
        base_name = f"{root.name}-vibecheck-{_timestamp()}"
        counter = 1
        while True:
            name = base_name if counter == 1 else f"{base_name}-{counter}"
            candidate = root.parent / name
            if paths.is_within(candidate, root):
                raise OperationalError(
                    "Could not choose a safe output folder outside the scanned folder."
                )
            try:
                candidate.mkdir(parents=True, exist_ok=False)
            except FileExistsError:
                counter += 1
                if counter > 1000:
                    raise OperationalError(
                        "Could not create an output folder next to the scanned project."
                    ) from None
                continue
            return candidate.resolve()
    except UsageError:
        raise
    except OperationalError:
        raise
    except OSError as exc:
        raise OperationalError(
            "Could not create the output folder because of a file or system error."
        ) from exc


def run_scan(
    folder: str | os.PathLike[str],
    *,
    offline: bool = False,
    no_ai: bool = False,
    json_output: bool = False,
    output: str | os.PathLike[str] | None = None,
    ollama_model: str | None = None,
    verbose: bool = False,
) -> ScanExecution:
    """Scan *folder* read-only and return the result and output locations."""
    del ollama_model, verbose
    root = _resolve_folder(folder)
    if output is not None:
        _validate_explicit_output(output, root)

    sandbox = _create_sandbox(root)
    try:
        try:
            project = detect_project(root)
            runner_outcomes = list(run_scanners(project, sandbox, offline=bool(offline)))
            outcomes = _assemble_outcomes(runner_outcomes, _placeholder_outcomes(project))
            merge_result = merge_outcomes(outcomes)
            warnings = _combine_warnings(project.warnings, merge_result.warnings)
            result = ScanResult(
                scanned_folder=root.name,
                modes={"offline": bool(offline), "no_ai": bool(no_ai)},
                checks=merge_result.checks,
                findings=merge_result.findings,
                warnings=warnings,
            )

            output_dir = _prepare_output_dir(output, root)
            json_path: Path | None = None
            if json_output:
                json_path = output_dir / "findings.json"
                write_json_report(result, json_path)
            return ScanExecution(result=result, output_dir=output_dir, json_path=json_path)
        except VibeCheckError:
            raise
        except OSError as exc:
            raise OperationalError(
                "VibeCheck could not complete the scan because of a file or system error."
            ) from exc
        except Exception as exc:
            raise OperationalError(
                "VibeCheck could not complete the scan because of an unexpected error "
                f"({type(exc).__name__})."
            ) from exc
    finally:
        shutil.rmtree(sandbox, ignore_errors=True)
