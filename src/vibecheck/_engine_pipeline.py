"""Parallel scan pipeline and task execution."""

from __future__ import annotations

import dataclasses
import hashlib
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor, wait
from pathlib import Path

from vibecheck._engine_ai import apply_ai_review
from vibecheck._engine_summary import (
    _REASON_LIMIT,
    _apply_overrides,
    _build_readiness,
    _build_summary,
    _now_utc,
    _Outcome,
    _status_from_outcome,
    build_profile,
)
from vibecheck.cache import cache_key, config_digest, store_for, user_cache_dir
from vibecheck.checks import Check, CheckContext, CheckResult, iter_checks
from vibecheck.config import (
    ConfigError,
    ScanOverrides,
    VibeCheckConfig,
    apply_rule_config,
)
from vibecheck.filesystem import FileIndex, ScanInterrupted, build_file_index
from vibecheck.graph.builder import build_graph
from vibecheck.ignore import load_ignore_matcher
from vibecheck.lenses import parse_lens_selection, run_lenses
from vibecheck.merge import merge_findings, sort_findings
from vibecheck.models import (
    AIScanStatus,
    Finding,
    ScannerKind,
    ScannerState,
    ScannerStatus,
    ScanReport,
)
from vibecheck.redaction import redact_findings, redact_scan_report, redact_text
from vibecheck.runners.base import Runner, RunnerContext, ToolResult

_PENDING_GRACE_SECONDS = 0.25
_INTERRUPT_GRACE_SECONDS = 2.0


def _task_cache_key(task_name: str, version: str, digest: str, index: FileIndex) -> str:
    entries = [f"{source.sha256}:{hashlib.sha256(source.relative.encode('utf-8')).hexdigest()}" for source in index.all_files]
    return cache_key(task_name, version, digest, entries)


def _validate_cache_location(config: VibeCheckConfig, target: Path) -> None:
    if not config.cache_enabled:
        return
    resolved = (config.cache_dir if config.cache_dir is not None else user_cache_dir()).expanduser().resolve()
    folder = target if target.is_dir() else target.parent
    try:
        resolved.relative_to(folder.resolve())
    except ValueError:
        return
    raise ConfigError("cache directory may not be inside the scanned target; choose a cache path outside the target or disable the cache")


def _check_task(check: Check, context: CheckContext, digest: str) -> _Outcome:
    started = time.monotonic()
    store = store_for(context.config)
    cache_id = _task_cache_key(f"check:{check.name}", check.version, digest, context.files)
    if store is not None:
        cached = store.read_findings(cache_id)
        if cached is not None:
            return _Outcome(
                name=check.name,
                kind=ScannerKind.BUILTIN,
                version=check.version,
                status=ScannerState.CACHED,
                reason="cache hit",
                findings=cached,
            )
    try:
        raw_result = check.run(context)
        if isinstance(raw_result, CheckResult):
            produced = tuple(redact_findings(raw_result.findings))
            extra_statuses: tuple[ScannerStatus, ...] = (
                (
                    dataclasses.replace(
                        raw_result.status,
                        reason=redact_text(raw_result.status.reason)[:_REASON_LIMIT],
                    ),
                )
                if raw_result.status is not None
                else ()
            )
        else:
            produced = tuple(redact_findings(raw_result))
            extra_statuses = ()
    except ScanInterrupted as error:
        return _Outcome(
            name=check.name,
            kind=ScannerKind.BUILTIN,
            version=check.version,
            status=ScannerState.TIMED_OUT,
            reason="scan timed out" if error.timed_out else "scan cancelled",
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    except Exception as error:  # noqa: BLE001 - one bad check must not stop the scan
        return _Outcome(
            name=check.name,
            kind=ScannerKind.BUILTIN,
            version=check.version,
            status=ScannerState.FAILED,
            reason=redact_text(str(error))[:_REASON_LIMIT] or "check failed",
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    duration_ms = int((time.monotonic() - started) * 1000)
    cacheable = all(
        status.status is ScannerState.RAN for status in extra_statuses
    )
    if store is not None and not context.files.incomplete and cacheable:
        store.write(
            cache_id,
            task=f"check:{check.name}",
            status=ScannerState.RAN,
            findings=produced,
            duration_ms=duration_ms,
        )
    return _Outcome(
        name=check.name,
        kind=ScannerKind.BUILTIN,
        version=check.version,
        status=ScannerState.RAN,
        findings=produced,
        duration_ms=duration_ms,
        extra_statuses=extra_statuses,
    )


def _runner_task(
    runner: Runner,
    context: RunnerContext,
    digest: str,
) -> _Outcome:
    started = time.monotonic()
    store = store_for(context.config)
    if context.config.offline and getattr(runner, "requires_network", False):
        return _Outcome(
            name=runner.name,
            kind=ScannerKind.EXTERNAL,
            version=runner.version,
            status=ScannerState.SKIPPED,
            reason="offline mode",
        )
    reason = runner.applicability(context)
    if reason is not None:
        return _Outcome(
            name=runner.name,
            kind=ScannerKind.EXTERNAL,
            version=runner.version,
            status=ScannerState.SKIPPED,
            reason=redact_text(reason)[:_REASON_LIMIT],
        )
    cache_id = _task_cache_key(f"runner:{runner.name}", runner.version, digest, context.files)
    if store is not None:
        cached = store.read_findings(cache_id)
        if cached is not None:
            return _Outcome(
                name=runner.name,
                kind=ScannerKind.EXTERNAL,
                version=runner.version,
                status=ScannerState.CACHED,
                reason="cache hit",
                findings=cached,
            )
    try:
        result: ToolResult = runner.run(context)
    except Exception as error:  # noqa: BLE001 - a runner must not stop the scan
        return _Outcome(
            name=runner.name,
            kind=ScannerKind.EXTERNAL,
            version=runner.version,
            status=ScannerState.FAILED,
            reason=redact_text(str(error))[:_REASON_LIMIT] or "scanner failed",
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    findings = tuple(redact_findings(result.findings))
    duration_ms = result.duration_ms or int((time.monotonic() - started) * 1000)
    if store is not None and result.status is ScannerState.RAN and not context.files.incomplete:
        store.write(
            cache_id,
            task=f"runner:{runner.name}",
            status=ScannerState.RAN,
            findings=findings,
            duration_ms=duration_ms,
        )
    return _Outcome(
        name=runner.name,
        kind=ScannerKind.EXTERNAL,
        version=runner.version,
        status=result.status,
        reason=redact_text(result.reason)[:_REASON_LIMIT],
        findings=findings,
        duration_ms=duration_ms,
        output_truncated=result.output_truncated,
    )


def _run_tasks(
    tasks: list[tuple[str, str, object]],
    concurrency: int,
    scan_deadline: float,
    cancel_event: threading.Event,
) -> list[_Outcome]:
    """Run tasks on a bounded pool and mark anything unfinished as timed out."""
    if not tasks:
        return []
    executor = ThreadPoolExecutor(max_workers=max(1, concurrency))
    futures: dict[Future, tuple[str, str]] = {}
    try:
        for kind, name, callable_task in tasks:
            futures[executor.submit(callable_task)] = (kind, name)  # type: ignore[arg-type]
        try:
            remaining = max(0.0, scan_deadline - time.monotonic())
            done, pending = wait(futures, timeout=remaining)
            if pending:
                cancel_event.set()
                extra_done, pending = wait(pending, timeout=_PENDING_GRACE_SECONDS)
                done |= extra_done
        except BaseException:
            cancel_event.set()
            for future in futures:
                future.cancel()
            wait(futures, timeout=_INTERRUPT_GRACE_SECONDS)
            raise
        outcomes: list[_Outcome] = []
        for future, (kind, name) in futures.items():
            if future in done and not future.cancelled():
                try:
                    outcomes.append(future.result())
                except Exception:  # noqa: BLE001 - defensive: worker mishap
                    outcomes.append(
                        _Outcome(
                            name=name,
                            kind=ScannerKind(kind),
                            version="1",
                            status=ScannerState.FAILED,
                            reason="task failed",
                        )
                    )
            else:
                future.cancel()
                outcomes.append(
                    _Outcome(
                        name=name,
                        kind=ScannerKind(kind),
                        version="1",
                        status=ScannerState.TIMED_OUT,
                        reason="scan timed out",
                    )
                )
        return outcomes
    finally:
        executor.shutdown(wait=False, cancel_futures=True)




def run_scan_pipeline(target: Path, *, config: VibeCheckConfig, overrides: ScanOverrides | None = None,
                      ai_reviewer: object | None = None, checks: list[Check] | tuple[Check, ...] | None = None,
                      runners: list[Runner] | tuple[Runner, ...] | None = None, lenses: tuple[str, ...] = (),
                      default_runners_factory) -> ScanReport:
    selected_lenses = parse_lens_selection(lenses) if lenses else ()
    effective = _apply_overrides(config, overrides)
    target_path = Path(target)
    if not target_path.exists() and not target_path.is_symlink():
        raise FileNotFoundError(f"target does not exist: {target}")

    scan_deadline = time.monotonic() + effective.scan_timeout_seconds
    cancel_event = threading.Event()
    config_root = target_path if target_path.is_dir() else target_path.parent
    file_target = None if target_path.is_dir() else target_path.name
    _validate_cache_location(effective, target_path)
    matcher = load_ignore_matcher(config_root, effective, file_target=file_target)
    index = build_file_index(
        target_path,
        config=effective,
        matcher=matcher,
        deadline_monotonic=scan_deadline,
        cancel_event=cancel_event,
    )
    profile = build_profile(index, effective)
    digest = config_digest(effective)

    check_context = CheckContext(root=index.root, profile=profile, config=effective, files=index, deadline_monotonic=scan_deadline)
    runner_context = RunnerContext(root=index.root, profile=profile, config=effective, files=index, deadline_monotonic=scan_deadline, cancel_event=cancel_event)
    discovered_checks = list(checks) if checks is not None else list(iter_checks())
    discovered_runners = list(runners) if runners is not None else list(default_runners_factory())

    tasks: list[tuple[str, str, object]] = [
        (ScannerKind.BUILTIN.value, check.name, lambda check=check: _check_task(check, check_context, digest))
        for check in discovered_checks
    ]
    tasks.extend(
        (ScannerKind.EXTERNAL.value, runner.name, lambda runner=runner: _runner_task(runner, runner_context, digest))
        for runner in discovered_runners
    )
    outcomes = _run_tasks(tasks, effective.concurrency, scan_deadline, cancel_event)
    outcomes.sort(key=lambda outcome: (outcome.name, outcome.kind.value))

    if tuple(index.warnings) != profile.warnings:
        profile = dataclasses.replace(profile, warnings=tuple(index.warnings))

    scanner_statuses: list[ScannerStatus] = []
    all_findings: list[Finding] = []
    for outcome in outcomes:
        configured = apply_rule_config(list(outcome.findings), effective)
        scanner_statuses.append(_status_from_outcome(outcome, len(configured)))
        scanner_statuses.extend(outcome.extra_statuses)
        all_findings.extend(configured)
    scanner_statuses.sort(key=lambda status: (status.name, status.kind.value))

    findings = merge_findings(all_findings)
    incomplete = index.incomplete or any(
        status.status in {ScannerState.MISSING, ScannerState.FAILED, ScannerState.TIMED_OUT, ScannerState.SKIPPED}
        or status.output_truncated for status in scanner_statuses
    )
    summary = _build_summary(findings, scanner_statuses, incomplete)
    readiness = _build_readiness(findings, incomplete)
    report = ScanReport(generated_at=_now_utc(), target=str(target), profile=profile,
                        findings=tuple(findings), scanner_statuses=tuple(scanner_statuses),
                        readiness=readiness, summary=summary, ai=AIScanStatus())

    report = apply_ai_review(report, index, effective, overrides, ai_reviewer)
    if selected_lenses:
        lens_graph = build_graph(index, config=effective, findings=report.findings)
        lens_run = run_lenses(lens_graph, selected=selected_lenses, files=index, config=effective)
        merged = merge_findings([*report.findings, *redact_findings(lens_run.findings)])
        incomplete = report.summary.incomplete or any(result.incomplete for result in lens_run.results)
        report = dataclasses.replace(report, findings=tuple(sort_findings(merged)),
                                     readiness=_build_readiness(merged, incomplete),
                                     summary=_build_summary(merged, list(report.scanner_statuses), incomplete))

    return redact_scan_report(report)
