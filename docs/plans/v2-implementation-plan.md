# VibeCheck v2.0 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the complete VibeCheck v2.0 read-only scanner, verifier, MCP server, exporter, optional AI review, and interactive report while preserving the v1 checks and all 71 regression cases.

**Architecture:** A bounded snapshot feeds parallel built-in and external adapters; results pass through one canonicalization, redaction, merge, and readiness pipeline into immutable scan/verify models. CLI, HTML, JSON, SARIF, prompt, MCP, and AI layers consume only those redacted models. Each workstream owns a disjoint file set, and integration tests route defects back to the stream that owns the affected module.

**Tech Stack:** Python 3.11+, Click 8.1.8, Rich 13.9.4, pytest, standard-library `ast`, `tomllib`, `json`, `urllib`, `subprocess`, `html`, `hashlib`, and `concurrent.futures`. No MCP/AI runtime dependency is required.

**Spec:** [`docs/plans/v2-architecture.md`](v2-architecture.md), implementing `docs/plans/v2-master-directive.md`.

## Global Constraints

- Strictly read-only on target repos: never import, execute or evaluate target repository code, never install dependencies into the scanned project, never write reports or cache/state files inside the scanned folder unless the user explicitly passes an output path inside it.
- Zero secret leakage everywhere: raw secret values must never appear unmasked in HTML reports, JSON outputs, SARIF files, terminal logs, prompt bundles, MCP tool responses, or outbound `--ai` payloads. Mask consistently (e.g. `AKIA************B3VC`) across both native checks and external scanner messages (including Bandit/Semgrep/Gitleaks quotes).
- Radical honesty over false reassurance: if a scanner is missing, timed out, skipped, or inapplicable, explicitly report its status and reason. Never present an incomplete scan as "clean".
- Plain English first: every finding explains where it is, what is broken, what bad thing can happen in real life, and how to fix it without assuming CWE/AppSec jargon.
- Offline deterministic core by default: base `vibecheck scan <path>` stays fast, deterministic, functional without an LLM key or network (`--offline` guarantees zero outbound requests).
- Python 3.11+; Click 8.1.8 and Rich 13.9.4 are the only required runtime dependencies. MCP and AI use the standard library.
- Every check has positive, negative, and adversarial-pattern fixtures. Every task follows RED → GREEN → REFACTOR and ends in a focused commit.
- Never modify a file outside the task's ownership map in `docs/plans/v2-architecture.md` §8.
- Raw scanner stdout/stderr, target source, API keys, and cache paths are never journaled, cached, or rendered.

## Review Focus

These are the highest-risk inputs not fully pinned by a single feature test; each line has an owning test below.

1. A target is an ordinary file, sits below a parent named `build`, or is scanned from its own directory — the CLI must scan exactly that file/tree without path-based self-exclusion or an implicit write.
2. A target contains an escaping file/directory symlink, a FIFO, a >1 MiB source file, or changes size between `stat` and read — no outside bytes may be read, no hang may occur, and the report must say it was incomplete.
3. A scanner returns invalid UTF-8, invalid JSON, a path outside the target, a multi-megabyte line, or output after timeout — it must become a bounded failed/timed-out status without leaking output or corrupting findings.
4. A filename, snippet, scanner message, or baseline contains `<script>`, terminal control bytes, prompt-injection text, or a secret in a URL query — every renderer/protocol must escape it and every secret must remain masked.
5. A verifier receives a v1 baseline array, a finding shifted several lines, or a suppression/secret moved just outside the flagged line — it must migrate the baseline, keep fingerprints stable, and classify the cheat without writing Git state.

---

# Wave 1 — Blocking Core (owner: 1)

### Task 1: Freeze canonical models and serialization

**Files:**
- Create: `src/vibecheck/models.py`
- Create: `tests/test_models.py`, `tests/test_schema_compat.py`
- Fixture: `tests/fixtures/core/scan-report.v2.json`, `tests/fixtures/core/legacy-findings.json`

**Interfaces:**
- Produces: every model, enum, constant, and helper in architecture §6.1.
- Consumes: standard library only.

- [ ] **Step 1: Write failing model tests**

Test `Finding()` derives `fingerprint`/`id`; moving a snippet from line 3 to 30 leaves both unchanged; `Severity.HIGH.value == "fix_now"`; `end_line < line` raises `ValueError`; a scan-report v2 fixture round-trips exactly; a v1 array coerces to findings and `critical/high → fix_now`, `medium → fix_soon`, `low/info → minor`.

```python
assert moved.id == original.id
assert model_to_dict(scan_report_from_dict(json.loads(fixture))) == json.loads(fixture)
assert coerce_legacy_finding(legacy).severity is Severity.FIX_NOW
```

- [ ] **Step 2: Run tests and verify failure**

Run: `pytest tests/test_models.py tests/test_schema_compat.py -v`  
Expected: collection FAIL because `vibecheck.models` v2 names are absent.

- [ ] **Step 3: Implement the frozen models**

Implement all exact signatures/defaults from architecture §6.1. Use normalized POSIX paths, the `fp1` SHA-256 algorithm, tuple fields, UTC `...Z` timestamps supplied by callers, strict enum parsing, and compatibility coercion. Do not validate secret-like text here; redaction is an adapter boundary.

- [ ] **Step 4: Verify the model contract**

Run: `pytest tests/test_models.py tests/test_schema_compat.py -v`  
Expected: PASS, including unchanged IDs across line shifts and exact JSON round-trip.

- [ ] **Step 5: Commit**

```bash
git add src/vibecheck/models.py tests/test_models.py tests/test_schema_compat.py tests/fixtures/core
git commit -m "add canonical v2 report models"
```

### Task 2: Build the universal redaction layer

**Files:**
- Create: `src/vibecheck/redaction.py`, `src/vibecheck/masking.py`
- Create: `tests/test_redaction.py`
- Fixture: `tests/fixtures/core/secrets.txt`

**Interfaces:**
- Consumes: `Finding`, `model_to_dict`.
- Produces: `mask_secret`, `redact_text`, `redact_finding`, `redact_findings`, `redact_payload`, `redacted_keys`, `is_sensitive_key` from §6.3.

- [ ] **Step 1: Write failing redaction tests**

Assert exact masks and fixed width:

```python
assert mask_secret("short") == "********"
assert mask_secret("AKIA1234567890B3VC") == "AKIA************B3VC"
assert mask_secret(mask_secret("AKIA1234567890B3VC")) == mask_secret("AKIA1234567890B3VC")
assert "AKIA1234567890B3VC" not in redact_text(fixture_text)
assert redacted_keys({"api_key": "secret", "safe": 1}) == ("api_key",)
```

Cover OpenAI/Anthropic/Stripe/GitHub/AWS keys, PEM blocks, bearer headers, credential URLs, quoted assignment values, nested finding fields, and exception text.

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/test_redaction.py -v`  
Expected: FAIL because the module is absent.

- [ ] **Step 3: Implement one idempotent redactor**

Use the fixed masks in §6.3, bounded expressions, recursive mapping/list handling, sensitive-key matching, scanner exception cleanup, and `redacted_keys` returning dotted paths only. Make `masking.py` re-export the implementation.

- [ ] **Step 4: Run tests and leak scan**

Run: `pytest tests/test_redaction.py -v`  
Expected: PASS; every raw fixture token is absent from every output shape.

- [ ] **Step 5: Commit**

```bash
git add src/vibecheck/redaction.py src/vibecheck/masking.py tests/test_redaction.py tests/fixtures/core/secrets.txt
git commit -m "add universal secret redaction"
```

### Task 3: Implement config loading and precedence

**Files:**
- Create: `src/vibecheck/config.py`
- Create: `tests/test_config.py`
- Fixture: `tests/fixtures/core/vibecheck.toml`, `tests/fixtures/core/bad-config.toml`

**Interfaces:**
- Produces: `ConfigError`, `RuleOverride`, `ScanOverrides`, `VibeCheckConfig`, `load_config` from §6.2.
- Consumes: `tomllib`, `Severity`, `Confidence`, `FindingCategory`.

- [ ] **Step 1: Write failing configuration tests**

Assert exact defaults (`concurrency == 4`, `max_file_bytes == 1_048_576`, `fail_on is Severity.FIX_NOW`); test `CLI > env > TOML > defaults`; test nested rule override, array replacement, trusted packages, unknown-key rejection, malformed TOML, and `fail_on="none"` mapping to `None`.

```python
assert load_config(root).max_file_bytes == 1_048_576
assert load_config(root, overrides=ScanOverrides(concurrency=9)).concurrency == 9
with pytest.raises(ConfigError):
    load_config(root, overrides=ScanOverrides(config_path=bad_path))
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/test_config.py -v`  
Expected: FAIL because `vibecheck.config` is absent.

- [ ] **Step 3: Implement strict parsing and precedence**

Read only explicit config or root `vibecheck.toml`; reject unknown keys/types and out-of-range limits; never accept executable command, URL, mirror, or plugin settings. Record applied source names in precedence order. Implement the documented `VIBECHECK_*` variables.

- [ ] **Step 4: Verify**

Run: `pytest tests/test_config.py -v`  
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/vibecheck/config.py tests/test_config.py tests/fixtures/core/vibecheck.toml tests/fixtures/core/bad-config.toml
git commit -m "add validated configuration loading"
```

### Task 4: Implement ignore matching and the safe file snapshot

**Files:**
- Create: `src/vibecheck/ignore.py`, `src/vibecheck/filesystem.py`
- Create: `tests/test_ignore.py`, `tests/test_filesystem.py`
- Fixture directory: `tests/fixtures/core/ignore-tree/`

**Interfaces:**
- Consumes: `VibeCheckConfig`, geometry from §6.2–6.4.
- Produces: `IgnoreMatcher`, `load_ignore_matcher`, `matches_any_pattern`, `FileIndex`, `SourceFile`, `ScanInterrupted`.

- [ ] **Step 1: Write failing ignore and boundary tests**

Test negative patterns (`!keep.txt`), anchored patterns, directory suffixes, `**`, character classes, mandatory excludes, and that an ancestor named `build` does not exclude the root. For filesystem tests, create an escaping symlink, FIFO, binary `.py`, non-UTF-8 `.py`, oversized `.py`, and a target with total count/bytes below the original limits; assert the escaping bytes never appear, no FIFO open occurs, and `FileIndex.warnings` explains every skip without a raw path outside root.

```python
assert matcher.is_ignored("dist/app.js")
assert not matcher.is_ignored("src/dist/app.js")
assert index.read("bad_encoding.py").text.startswith("caf")
assert all("outside" not in warning for warning in index.warnings)
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/test_ignore.py tests/test_filesystem.py -v`  
Expected: FAIL because modules are absent.

- [ ] **Step 3: Implement root-relative path safety**

Implement gitignore matching with last-match wins and mandatory exclusions evaluated last. For the snapshot, resolve the root once, use `lstat`, skip symlinks/special files, open no-follow when available, re-check `fstat`, read at most the cap plus one, decode UTF-8 with replacement, compute SHA-256, sort paths, and raise `ScanInterrupted` from iteration at deadline.

- [ ] **Step 4: Verify boundary behavior**

Run: `pytest tests/test_ignore.py tests/test_filesystem.py -v`  
Expected: PASS with no outside-root content and deterministic order.

- [ ] **Step 5: Commit**

```bash
git add src/vibecheck/ignore.py src/vibecheck/filesystem.py tests/test_ignore.py tests/test_filesystem.py tests/fixtures/core/ignore-tree
git commit -m "add safe project snapshot and ignore semantics"
```

### Task 5: Add canonical rules, fingerprints, and deterministic merge

**Files:**
- Create: `src/vibecheck/rules.py`, replace `src/vibecheck/merge.py`
- Create: `tests/test_rules_merge.py`
- Modify: `tests/test_merge.py` (frozen migration behavior)

**Interfaces:**
- Produces: `canonicalize_finding`, `merge_findings`, `sort_findings`, `get_rule`, `list_rules`.
- Consumes: `Finding`, source rules, fingerprints, priority table from §6.6.

- [ ] **Step 1: Write failing merge tests**

Cover same fingerprint at different lines, overlapping unanchored line ranges, different rules on one line, path separators/`./`, unknown rule canonicalization, and each source-priority rung. Assert one survivor, stable input-independent order, and retained `rule` provenance.

```python
assert len(merge_findings([gitleaks_finding, bandit_finding])) == 1
assert merge_findings([ai_finding, native_finding])[0].tool == "vibecheck"
assert [f.fingerprint for f in sort_findings(findings)] == expected_order
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/test_rules_merge.py tests/test_merge.py -v`  
Expected: FAIL under v1 merge because line-shift and priority cases disagree.

- [ ] **Step 3: Implement taxonomy and merge**

Map known v1 and v2 source rules to canonical IDs; map unknown rules to `safe(tool).safe(rule)`. Group by fingerprint; use same-rule/path/overlap only when both anchors are `<no-anchor>`; choose according to the frozen priority/confidence/field tuple; sort by the frozen key. Keep `dedupe_secrets` as a deprecated wrapper.

- [ ] **Step 4: Verify**

Run: `pytest tests/test_rules_merge.py tests/test_merge.py -v`  
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/vibecheck/rules.py src/vibecheck/merge.py tests/test_rules_merge.py tests/test_merge.py
git commit -m "add canonical rule identity and fingerprint merge"
```

### Task 6: Replace runner subprocess handling with a bounded protocol

**Files:**
- Modify: `src/vibecheck/runners/base.py`, `src/vibecheck/runners/__init__.py`, all existing `src/vibecheck/runners/*.py`
- Create: `tests/test_runner_boundary.py`
- Modify existing runner tests for the new signatures: `tests/test_eslint.py`, `tests/test_gitleaks.py`, `tests/test_npm_audit.py`, `tests/test_pip_audit.py`, `tests/test_runners.py`, `tests/test_semgrep.py`

**Interfaces:**
- Produces: `ToolResult`, `RunnerContext`, `Runner`, `run_tool` from §6.5.
- Consumes: `ScannerStatus`, `FileIndex`, redaction.

- [ ] **Step 1: Write failing process-boundary tests**

Use tiny Python child processes (test-only) to test missing executable, exit 0/1, timeout, output cap, non-UTF-8 bytes, stderr secret, parser exception, and cancellation. Assert a timed-out child is dead, raw secret is absent from `ToolResult`, and `output_truncated` is true.

```python
result = run_tool([sys.executable, "child.py"], ..., timeout=0.05)
assert result.status is ScannerState.TIMED_OUT
assert "AKIA1234567890B3VC" not in result.reason
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/test_runner_boundary.py -v`  
Expected: FAIL because raw stdout is currently retained and timeouts lack process-group cleanup.

- [ ] **Step 3: Implement safe execution and adapters**

Use argv/`shell=False`, sanitized env, isolated scanner config flags, process groups, incremental output cap, deadline cancellation, replacement decoding, parser validation, and redaction. Convert each adapter to return explicit skipped/missing/failed/timed-out statuses and deterministic findings. Make `applicability` explicit; never call target config or lifecycle scripts.

- [ ] **Step 4: Run parser and boundary tests**

Run: `pytest tests/test_runner_boundary.py tests/test_eslint.py tests/test_gitleaks.py tests/test_npm_audit.py tests/test_pip_audit.py tests/test_runners.py tests/test_semgrep.py -v`  
Expected: PASS, with live Ruff/Bandit tests skipped only through an explicit missing-binary reason.

- [ ] **Step 5: Commit**

```bash
git add src/vibecheck/runners tests/test_runner_boundary.py tests/test_eslint.py tests/test_gitleaks.py tests/test_npm_audit.py tests/test_pip_audit.py tests/test_runners.py tests/test_semgrep.py
git commit -m "make external scanners bounded and truthful"
```

### Task 7: Freeze the built-in check protocol and discovery

**Files:**
- Modify: `src/vibecheck/checks/base.py`, `src/vibecheck/checks/__init__.py`
- Create: `tests/test_checks_base.py`

**Interfaces:**
- Produces: `Check`, `CheckContext`, `CheckResult`, `make_finding`, `parse_python`, `line_of`, `fix_prompt_for`, `iter_checks`.
- Consumes: `FileIndex`, `Finding`, rule metadata.

- [ ] **Step 1: Write failing protocol tests**

Assert helper output has canonical ID/fingerprint/redacted snippet; `iter_checks()` is sorted; duplicate check names or rule IDs fail loudly; modules outside `vibecheck.checks` are never imported; deadline exhaustion raises `ScanInterrupted`.

```python
assert iter_checks() == tuple(sorted(iter_checks(), key=lambda check: check.name))
with pytest.raises(RuntimeError, match="duplicate check"):
    validate_checks((duplicate, duplicate))
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/test_checks_base.py -v`  
Expected: FAIL because context/protocol helpers are absent.

- [ ] **Step 3: Implement the protocol and trusted discovery**

Add the architecture helpers, context-specific file iteration, deterministic module discovery via `pkgutil.iter_modules` on the package, rule/name validation, and compatibility wrappers. Checks must use the shared redactor before return.

- [ ] **Step 4: Verify old checks still import**

Run: `pytest tests/test_checks_base.py tests/test_checks.py -v`  
Expected: PASS; v1 check bodies run through compatible helper defaults.

- [ ] **Step 5: Commit**

```bash
git add src/vibecheck/checks/base.py src/vibecheck/checks/__init__.py tests/test_checks_base.py
git commit -m "add bounded check protocol and registry"
```

### Task 8: Build the parallel engine, cache, and project profile

**Files:**
- Create: `src/vibecheck/engine.py`, `src/vibecheck/cache.py`
- Replace: `src/vibecheck/detect.py`
- Create: `tests/test_engine.py`

**Interfaces:**
- Produces: `run_scan`, `build_profile`, cache read/write helpers.
- Consumes: `FileIndex`, checks, runners, merge, redaction, readiness policy.

- [ ] **Step 1: Write failing engine tests**

Use three fake checks with varied delays and one blocking child runner. Assert output order is stable despite completion order; scanner missing/timeout/failed/skipped appears in `scanner_statuses`; incomplete summary is true; the global deadline cancels pending work; cache stores no source path or raw token; a cache hit never upgrades a skipped result.

```python
assert [f.id for f in run_scan(root, config=config).findings] == [f.id for f in reverse_run.findings]
assert any(status.status is ScannerState.TIMED_OUT for status in report.scanner_statuses)
assert "AKIA1234567890B3VC" not in cache_bytes.decode("utf-8")
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/test_engine.py -v`  
Expected: FAIL because the engine/cache do not exist.

- [ ] **Step 3: Implement orchestration and readiness**

Run immutable contexts through the fixed worker pool; derive profile; enforce global/child deadlines; validate paths/text; redact, merge, summarize, and compute readiness. Implement the OS-user cache with versioned hash keys, atomic private writes, expiry, and corruption tolerance. Never write under the target by default.

- [ ] **Step 4: Verify deterministic, incomplete, and cached paths**

Run: `pytest tests/test_engine.py -v`  
Expected: PASS; order and IDs match across runs, and timeout/missing statuses remain explicit.

- [ ] **Step 5: Commit**

```bash
git add src/vibecheck/engine.py src/vibecheck/cache.py src/vibecheck/detect.py tests/test_engine.py
git commit -m "add deterministic parallel scan engine"
```

### Task 9: Build the CLI dispatcher and output writes

**Files:**
- Replace: `src/vibecheck/cli.py`
- Create: `tests/test_cli_core.py`
- Fixture: `tests/fixtures/core/interactive-project/`

**Interfaces:**
- Produces: the full CLI surface in §6.7, exit translation, output path validation, and dynamic service calls.
- Consumes: `load_config`, `run_scan`, render/export services, later `verify` and MCP modules.

- [ ] **Step 1: Write failing Click tests**

Invoke through `CliRunner`: `--help` lists every command/flag; `--no-ai` returns 2; scan threshold returns 0/1 by `fail_on`; invalid config/output raises 2; no files are written without flags; explicit inside-target output is allowed and warning-only; `--json -` is pure JSON; two stdout targets return 2; `--ai --offline` returns 2; `--ai-dry-run --offline` is accepted.

```python
assert runner.invoke(main, ["scan", str(root), "--offline", "--fail-on", "none"]).exit_code == 0
assert runner.invoke(main, ["scan", str(root), "--no-ai"]).exit_code == 2
assert not (root / "vibecheck-report.html").exists()
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/test_cli_core.py -v`  
Expected: FAIL because the v2 command surface does not exist.

- [ ] **Step 3: Implement commands and atomic outputs**

Define exact names/defaults from §6.7. Lazy-import Wave 2 services only in callbacks. Validate mutually exclusive/required options, compute exit 2 for usage/operational failures, compute 1 for threshold/anti-cheat, and write explicit outputs atomically after scans. Redirect terminal noise when stdout is machine output.

- [ ] **Step 4: Run focused CLI tests**

Run: `pytest tests/test_cli_core.py -v`  
Expected: PASS for scan, help, config errors, write safety, and removed `--no-ai`.

- [ ] **Step 5: Commit**

```bash
git add src/vibecheck/cli.py tests/test_cli_core.py tests/fixtures/core/interactive-project
git commit -m "add v2 CLI and deterministic exits"
```

### Task 10: Migrate 63 core-owned legacy tests

**Files:**
- Modify: `tests/test_checks.py`, `tests/test_detect.py`, `tests/test_eslint.py`, `tests/test_gitleaks.py`, `tests/test_merge.py`, `tests/test_npm_audit.py`, `tests/test_pip_audit.py`, `tests/test_runners.py`, `tests/test_semgrep.py`

**Interfaces:**
- Consumes: v2 models/helpers from Tasks 1–9.
- Produces: 63 migrated regression cases; the other 8 report tests remain owned by 2E Task 32.

- [ ] **Step 1: Inventory all 63 cases and write migration assertions**

Map severity expectations to `fix_now/fix_soon/minor`, replace runner status literals with enums, replace raw-stdout assertions with sanitized fields, and replace v1 line-only merge assertions with v2 fingerprint/priority behavior. Assert no test is deleted:

```python
assert collected == {
    "test_checks.py": 20, "test_detect.py": 5, "test_eslint.py": 5,
    "test_gitleaks.py": 7, "test_merge.py": 6, "test_npm_audit.py": 4,
    "test_pip_audit.py": 6, "test_runners.py": 5, "test_semgrep.py": 5,
}
```

- [ ] **Step 2: Run before edits and verify semantic failures**

Run: `pytest tests/test_checks.py tests/test_detect.py tests/test_eslint.py tests/test_gitleaks.py tests/test_merge.py tests/test_npm_audit.py tests/test_pip_audit.py tests/test_runners.py tests/test_semgrep.py -v`  
Expected: semantic assertion failures under v2 models, not missing imports.

- [ ] **Step 3: Update fixtures/factories and assertions**

Use `make_finding` and model constructors, updated mask strings, explicit scanner states, and `pytest.skip` only when a live scanner binary is genuinely absent. Keep every positive and negative check case.

- [ ] **Step 4: Run with collection count**

Run: `pytest tests/test_checks.py tests/test_detect.py tests/test_eslint.py tests/test_gitleaks.py tests/test_merge.py tests/test_npm_audit.py tests/test_pip_audit.py tests/test_runners.py tests/test_semgrep.py --collect-only -q`  
Expected: 63 collected. Then run without `--collect-only`; expected: 63 passed (or 2 explicit skips for absent live binaries).

- [ ] **Step 5: Commit**

```bash
git add tests/test_checks.py tests/test_detect.py tests/test_eslint.py tests/test_gitleaks.py tests/test_merge.py tests/test_npm_audit.py tests/test_pip_audit.py tests/test_runners.py tests/test_semgrep.py
git commit -m "migrate core regression suite to v2 contracts"
```

# Wave 2 — Parallel Feature Streams

## 2A — Built-in Checks and Slopsquatting

### Task 11: Add structured manifest and lockfile parsers

**Files:**
- Create: `src/vibecheck/checks/manifest_parsers.py`
- Create: `tests/test_checks_v2_supply_chain.py`
- Fixtures: `tests/fixtures/checks_v2/manifests/{requirements.txt,pyproject.toml,uv.lock,poetry.lock,package.json,package-lock.json,pnpm-lock.yaml,yarn.lock,bun.lock}`

**Interfaces:**
- Produces: `PackageSpec(name: str, ecosystem: str, version_spec: str, declared_in: str, line: int | None, direct: bool)` and `parse_manifests(files: FileIndex) -> tuple[PackageSpec, ...]`.
- Consumes: `FileIndex`; `tomllib`, JSON, and restricted structural parsers only.

- [ ] **Step 1: Write failing positive/negative/malformed parser tests**

Assert exact package/ecosystem/line counts across all nine files, ignore comments and non-dependencies, preserve scoped npm names, parse Poetry dependency groups, and return a warning rather than a finding for malformed YAML/JSONC.

```python
assert {(p.name, p.ecosystem) for p in specs} == expected
assert parse_manifests(malformed_index) == ()
assert malformed_index.warnings
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/test_checks_v2_supply_chain.py -v`  
Expected: FAIL because parser module is absent.

- [ ] **Step 3: Implement deterministic parsers**

Use `tomllib` for TOML and JSON for JSON. Implement bounded shape-specific parsers for pnpm/Yarn and JSONC bun lock formats; never evaluate YAML tags, scripts, or expressions. Normalize PEP 503 names, keep scoped npm names, record source/line, sort output by `(ecosystem, name, declared_in, line)`.

- [ ] **Step 4: Verify**

Run: `pytest tests/test_checks_v2_supply_chain.py -v`  
Expected: PASS across all nine formats and malformed cases.

- [ ] **Step 5: Commit**

```bash
git add src/vibecheck/checks/manifest_parsers.py tests/test_checks_v2_supply_chain.py tests/fixtures/checks_v2/manifests
git commit -m "add structured dependency manifest parsers"
```

### Task 12: Upgrade package existence into slopsquatting intelligence

**Files:**
- Create: `src/vibecheck/checks/package_intel.py`, `src/vibecheck/checks/typosquat_data.py`
- Modify: `src/vibecheck/checks/nonexistent_packages.py`
- Extend: `tests/test_checks_v2_supply_chain.py`
- Fixture: `tests/fixtures/checks_v2/http/`

**Interfaces:**
- Produces: `LookupResult(exists: bool | None, age_days: int | None, status: str)`, `PackageLookup.lookup(name, ecosystem) -> LookupResult`, `PackageIntel.run(specs, *, offline, cache) -> PackageCheckReport`.
- Consumes: manifest parser, OS cache, redactor.

- [ ] **Step 1: Write failing static/online/offline tests**

Assert offline mode makes zero HTTP calls and still detects edit distance 1–2 typos against the bundled curated list; mocked PyPI/npm results flag nonexistent packages and packages under 30 days; trusted globs suppress findings but remain in records; failures produce unknown lookup status, not a finding.

```python
assert monkeypatch_http.calls == 0
assert any(s.name == "package-registry" and s.status is ScannerState.SKIPPED
           for s in intel.run(specs, offline=True).scanner_statuses)
assert "vibecheck.supply-chain.new-package" in rule_ids
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/test_checks_v2_supply_chain.py -v`  
Expected: FAIL on missing new-package/typosquat results and unintended network calls.

- [ ] **Step 3: Implement bounded package intelligence**

Bundle a curated top-package dataset; normalize names and compare SameEcosystem names with bounded Levenshtein distance. For online checks use only cached/remote PyPI and npm metadata with a 6-second timeout, no redirect to arbitrary hosts, fixed allowlisted endpoints, and at most four worker lookups. Apply `< 30 days` age rule, trusted patterns, redacted reasons, and honest statuses.

- [ ] **Step 4: Verify with mocked transport**

Run: `pytest tests/test_checks_v2_supply_chain.py -v`  
Expected: PASS with zero real network use.

- [ ] **Step 5: Commit**

```bash
git add src/vibecheck/checks/package_intel.py src/vibecheck/checks/typosquat_data.py src/vibecheck/checks/nonexistent_packages.py tests/test_checks_v2_supply_chain.py tests/fixtures/checks_v2/http
git commit -m "add offline typosquat and bounded package intelligence"
```

### Task 13: Add client-side secret and environment exposure checks

**Files:**
- Create: `src/vibecheck/checks/client_secret_exposure.py`
- Create: `tests/test_checks_v2_secrets.py`
- Fixture: `tests/fixtures/checks_v2/secrets/`

**Interfaces:**
- Produces: `CHECKS = (ClientSecretExposureCheck(),)` and `RULE_METADATA` for `vibecheck.secrets.client-exposure`.
- Consumes: check helpers, AST/tokenizer, redactor.

- [ ] **Step 1: Write positive/negative/adversarial tests**

Cover all six public prefixes, server-only key prefixes, database URLs, Supabase service-role, `"use client"` and client component paths, safe server-only references, and a secret split by concatenation/comments (`"AKIA" + "..."`) that must not be falsely flagged. Assert the stored snippet masks the credential.

```python
assert len(findings) == 1
assert findings[0].canonical_rule_id == "vibecheck.secrets.client-exposure"
assert raw_value not in findings[0].snippet
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/test_checks_v2_secrets.py -v`  
Expected: FAIL because the check module is absent.

- [ ] **Step 3: Implement structural client-boundary detection**

Parse Python AST and a bounded JS/TS tokenizer; identify public env names and component context without evaluating code. Require provider prefix, private-key shape, database URL, or explicit secret-name pairing to reduce generic-name noise. Redact before constructing findings and explain impact in plain English.

- [ ] **Step 4: Verify**

Run: `pytest tests/test_checks_v2_secrets.py -v`  
Expected: PASS, including non-concatenated negative fixture.

- [ ] **Step 5: Commit**

```bash
git add src/vibecheck/checks/client_secret_exposure.py tests/test_checks_v2_secrets.py tests/fixtures/checks_v2/secrets
git commit -m "add client-side secret exposure check"
```

### Task 14: Add BaaS and database policy checks

**Files:**
- Create: `src/vibecheck/checks/baas_misconfig.py`
- Create: `tests/test_checks_v2_baas.py`
- Fixture: `tests/fixtures/checks_v2/baas/`

**Interfaces:**
- Produces: `CHECKS`, `RULE_METADATA` for `vibecheck.baas.open-rules` and `vibecheck.baas.missing-rls`.
- Consumes: JSON/SQL structural parsing.

- [ ] **Step 1: Write failing tests**

Cover Firestore/storage/database rules with open read/write, expired rules, scoped authenticated rules; safe negative rules; SQL tables with and without `ENABLE ROW LEVEL SECURITY`; `USING (true)` write policies. Assert one canonical finding per rule location.

```python
assert {f.canonical_rule_id for f in findings} == {
    "vibecheck.baas.open-rules", "vibecheck.baas.missing-rls"
}
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/test_checks_v2_baas.py -v`  
Expected: FAIL because the module is absent.

- [ ] **Step 3: Implement structured flag and SQL analysis**

Parse JSON rules directly, tokenize rule expressions to distinguish time expiry and auth checks, and tokenize SQL migrations by statement/schema/policy. Never execute SQL. Report unknown/unparseable constructs as skipped check details internally without calling them clean.

- [ ] **Step 4: Verify**

Run: `pytest tests/test_checks_v2_baas.py -v`  
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/vibecheck/checks/baas_misconfig.py tests/test_checks_v2_baas.py tests/fixtures/checks_v2/baas
git commit -m "add BaaS and database policy checks"
```

### Task 15: Add unprotected AI and mutating-route checks

**Files:**
- Create: `src/vibecheck/checks/unprotected_routes.py`
- Create: `tests/test_checks_v2_routes.py`
- Fixture: `tests/fixtures/checks_v2/routes/`

**Interfaces:**
- Produces: `CHECKS`, `RULE_METADATA` for `vibecheck.auth.unprotected-ai-route` and `vibecheck.auth.unprotected-mutating-route`.
- Consumes: Python AST plus bounded JS/TS route tokenizer.

- [ ] **Step 1: Write failing tests**

Cover Next.js App/Pages routes, Express, Fastify, FastAPI, Flask, and Django; paid-provider calls; each destructive verb; inline/middleware auth and rate limiting; and a false-positive route with a string `"auth"` only. Assert paid AI route is `fix_now/high`; generic mutating route is `fix_soon/medium`.

```python
assert paid.severity is Severity.FIX_NOW
assert generic.severity is Severity.FIX_SOON and generic.confidence is Confidence.MEDIUM
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/test_checks_v2_routes.py -v`  
Expected: FAIL because the module is absent.

- [ ] **Step 3: Implement framework-aware shallow control-flow analysis**

Recognize route registration structurally, associate nearest function/middleware chain, identify provider sink and destructive verb, and require recognizable auth/rate-limit guard calls or framework decorators. Do not treat comments or strings as guards.

- [ ] **Step 4: Verify**

Run: `pytest tests/test_checks_v2_routes.py -v`  
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/vibecheck/checks/unprotected_routes.py tests/test_checks_v2_routes.py tests/fixtures/checks_v2/routes
git commit -m "add unprotected route checks"
```

### Task 16: Add auth, session, and production-footgun checks

**Files:**
- Create: `src/vibecheck/checks/auth_session.py`
- Create: `tests/test_checks_v2_auth.py`
- Fixture: `tests/fixtures/checks_v2/auth/`

**Interfaces:**
- Produces: `CHECKS`, `RULE_METADATA` for mock bypass, JWT verification disabled, insecure cookie, and localhost API URL.
- Consumes: Python AST, JSON/config parser, JS/TS tokenizer.

- [ ] **Step 1: Write failing tests**

Cover every pattern in directive Pillar B.5, negative production-safe examples, a localhost URL in backend config, and token strings that merely spell `dev-secret` without a comparison. Assert exact categories `auth` and unique fingerprints for two cookies in one block.

```python
assert {f.category for f in findings} == {FindingCategory.AUTH}
assert len({f.fingerprint for f in cookie_findings}) == 2
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/test_checks_v2_auth.py -v`  
Expected: FAIL because the module is absent.

- [ ] **Step 3: Implement semantic token checks**

Distinguish comparisons/fallback object creation/decoder flags/cookie options/client URL usage from comments and literals. Combine line ranges with the full object literal before flagging. Mask any literal value before creating the finding.

- [ ] **Step 4: Verify**

Run: `pytest tests/test_checks_v2_auth.py -v`  
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/vibecheck/checks/auth_session.py tests/test_checks_v2_auth.py tests/fixtures/checks_v2/auth
git commit -m "add auth and session footgun checks"
```

### Task 17: Add container and deployment risk checks

**Files:**
- Create: `src/vibecheck/checks/deploy_config.py`
- Create: `tests/test_checks_v2_deploy.py`
- Fixture: `tests/fixtures/checks_v2/deploy/`

**Interfaces:**
- Produces: `CHECKS`, `RULE_METADATA` for container and dangerous AI-glue rules.
- Consumes: Dockerfile parser, Python AST, SQL tokenizer, bound path-expression analysis.

- [ ] **Step 1: Write failing tests**

Cover real multi-stage Dockerfiles missing non-root `USER`, final-stage `ENV`/`ARG` secrets, `chmod 777`, unpinned production `:latest`; safe scratch/stage examples; `subprocess(..., shell=True)` reading request parameters; SQL formatting/f-strings; and `Path(...) / request.args[...]` traversal. Include comments/string negatives.

```python
assert "vibecheck.deploy.non-root-container" in rule_ids
assert "vibecheck.deploy.shell-injection" in rule_ids
assert safe_fixture_findings == []
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/test_checks_v2_deploy.py -v`  
Expected: FAIL because the module is absent.

- [ ] **Step 3: Implement bounded structural detection**

Parse Docker instructions without executing them and inspect only final image stages for runtime controls. Use AST/data-flow adjacency for request values reaching a sink and SQL construction. Redact environment literal values before output.

- [ ] **Step 4: Verify**

Run: `pytest tests/test_checks_v2_deploy.py -v`  
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/vibecheck/checks/deploy_config.py tests/test_checks_v2_deploy.py tests/fixtures/checks_v2/deploy
git commit -m "add container and unsafe glue checks"
```

### Task 18: Harden and republish the original nine checks

**Files:**
- Modify: `src/vibecheck/checks/undeclared_imports.py`, `placeholders.py`, `swallowed_errors.py`, `hardcoded_secrets.py`, `orphan_api_routes.py`, `env_files.py`, `debug_and_cors.py`, and `nonexistent_packages.py`
- Create: `tests/test_checks_v2_regression.py`

**Interfaces:**
- Produces: one `Check` object plus `CHECKS` and `RULE_METADATA` per original check module; stable v1 regression outcomes.
- Consumes: new manifest helpers, `FileIndex`, AST/tokenizer, redactor.

- [ ] **Step 1: Extend the original check subject coverage with adversarial cases**

The migrated `tests/test_checks.py` remains the W1-owned regression baseline. Add a separate 2A-owned adversarial suite that covers placeholder-marker strings that are data, non-UTF-8 source, multiline JS `catch`, secret-query redaction, env ignore negation, and monorepo local/import-name mapping. Assert no list/dict snippets leak into terminal/JSON.

```python
assert redact_text("https://example.test/?token=AKIA1234567890B3VC") == "https://example.test/?token=AKIA************B3VC"
assert all(f.snippet == redact_text(f.snippet) for f in findings)
```

- [ ] **Step 2: Run and verify failures**

Run: `pytest tests/test_checks_v2_regression.py -v`  
Expected: FAIL on the new adversarial cases while `tests/test_checks.py` continues to pass.

- [ ] **Step 3: Harden parsers and metadata**

Replace regex-only Python/JSON/TOML/JS parsing where chosen in the architecture, use snapshot reads, emit symbol anchors, set category/severity/confidence, add rule metadata, and route all snippets through the redactor. Preserve every original user-visible issue subject.

- [ ] **Step 4: Verify**

Run: `pytest tests/test_checks.py tests/test_checks_v2_regression.py -v`  
Expected: the 20 migrated baseline tests plus all new adversarial cases pass.

- [ ] **Step 5: Commit**

```bash
git add src/vibecheck/checks/undeclared_imports.py src/vibecheck/checks/placeholders.py src/vibecheck/checks/swallowed_errors.py src/vibecheck/checks/hardcoded_secrets.py src/vibecheck/checks/orphan_api_routes.py src/vibecheck/checks/env_files.py src/vibecheck/checks/debug_and_cors.py src/vibecheck/checks/nonexistent_packages.py tests/test_checks_v2_regression.py
git commit -m "harden original checks for v2"
```

## 2B — Verification and Anti-Cheat

### Task 19: Load baselines and read Git diffs safely

**Files:**
- Create: `src/vibecheck/baseline.py`, `src/vibecheck/diff.py`
- Create: `tests/test_verify_classification.py`, `tests/test_diff.py`
- Fixtures: `tests/fixtures/verify/{baseline-v2.json,baseline-v1.json,repo-a,repo-b}`

**Interfaces:**
- Produces: `load_baseline(path)`, `DiffSnapshot`, `ChangedFile`, `read_git_diff(root, base_ref)`.
- Consumes: model coercer and read-only Git commands.

- [ ] **Step 1: Write failing baseline/diff tests**

Assert v2 and v1 baseline loading; malformed JSON raises `ConfigError`; a shifted finding is classified `STILL_OPEN`, rematched by canonical/path/overlap; unchanged tree has no changes; a repo containing `.git/config` with external diff/fsmonitor commands cannot execute them; no index/status modification occurs.

```python
assert load_baseline(v1_path)[0].canonical_rule_id == "vibecheck.secrets.hardcoded"
assert (root / ".git" / "index").stat().st_mtime_ns == index_before
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/test_diff.py tests/test_verify_classification.py -v`  
Expected: FAIL because baseline/diff modules are absent.

- [ ] **Step 3: Implement allowed read-only Git access**

Invoke argv Git with `GIT_OPTIONAL_LOCKS=0`, `GIT_CONFIG_NOSYSTEM=1`, isolated config overrides for external diff/textconv/fsmonitor, `--no-ext-diff`, and `--no-textconv`. Cap diff bytes and parse unified hunks. Compare blob contents in memory only for moved-secret analysis. Never run target hooks or write refs.

- [ ] **Step 4: Verify**

Run: `pytest tests/test_diff.py tests/test_verify_classification.py -v`  
Expected: PASS; malicious Git config does not execute and index mtime is unchanged.

- [ ] **Step 5: Commit**

```bash
git add src/vibecheck/baseline.py src/vibecheck/diff.py tests/test_diff.py tests/test_verify_classification.py tests/fixtures/verify
git commit -m "add read-only baseline and diff loading"
```

### Task 20: Detect suppressions and swallowed exceptions

**Files:**
- Create: `src/vibecheck/anticheat.py`
- Extend: `tests/test_anticheat.py`
- Fixture: `tests/fixtures/verify/anti/`

**Interfaces:**
- Produces: `detect_suppressions(diff, baseline) -> tuple[AntiCheatEvent, ...]`; `detect_swallowed_exceptions(diff) -> tuple[AntiCheatEvent, ...]`.
- Consumes: `DiffSnapshot`; Python AST for added files, bounded tokens for JS/TS.

- [ ] **Step 1: Write failing detector tests**

Cover every suppression token in Pillar C.1 on the flagged line and within three lines, unchanged/removed suppressions that are not new, added bare/widened exception handlers, empty multiline catches, and safe handlers with logging/return. Assert only added lines trigger.

```python
assert events[0].kind is VerifyEvidenceKind.SUPPRESSION
assert safe_events == ()
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/test_anticheat.py -v`  
Expected: FAIL because `anticheat.py` is absent.

- [ ] **Step 3: Implement added-line analysis**

Parse hunks to identify added line ranges, inspect context around previous findings, and parse added/modified exception constructs. Return redacted evidence and stable event IDs; never infer from comments or strings.

- [ ] **Step 4: Verify**

Run: `pytest tests/test_anticheat.py -v`  
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/vibecheck/anticheat.py tests/test_anticheat.py tests/fixtures/verify/anti
git commit -m "add suppression and swallowed exception detection"
```

### Task 21: Detect test sabotage and moved secrets

**Files:**
- Modify: `src/vibecheck/anticheat.py`
- Extend: `tests/test_anticheat.py`, `tests/test_diff.py`
- Fixture: `tests/fixtures/verify/cheats/`

**Interfaces:**
- Produces: `detect_test_sabotage(diff)`, `detect_moved_secrets(diff, baseline, current)`.
- Consumes: diff blob data and changing-file classifications.

- [ ] **Step 1: Write failing tests**

Cover deleted test files/functions, pytest/unittest/JS skip forms, removed assertions, legitimate assertion refactor, secret removed from one path and added to another, and a secret added to a public env prefix. Assert old and new values never appear in event evidence.

```python
kinds = {event.kind for event in events}
assert VerifyEvidenceKind.TEST_SABOTAGE in kinds
assert VerifyEvidenceKind.MOVED_SECRET in kinds
assert raw_secret not in repr(events)
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/test_anticheat.py tests/test_diff.py -v`  
Expected: FAIL on missing sabotage/move events.

- [ ] **Step 3: Implement API-aware diff rules**

Classify changed paths/functions with AST where available, detect skip decorators/calls and assertion count removals, and compare normalized secret signals only in memory across removed/added blobs. Record source and destination locations plus redacted evidence.

- [ ] **Step 4: Verify**

Run: `pytest tests/test_anticheat.py tests/test_diff.py -v`  
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/vibecheck/anticheat.py tests/test_anticheat.py tests/test_diff.py tests/fixtures/verify/cheats
git commit -m "add test sabotage and moved secret detection"
```

### Task 22: Implement verification classification and report assembly

**Files:**
- Create: `src/vibecheck/verify.py`
- Create: `tests/test_verify_report.py`
- Fixture: `tests/fixtures/verify/before-after/`

**Interfaces:**
- Produces: `classify_verification(root, baseline, current, *, diff) -> VerifyReport` and `VerifyCommandResult(report: VerifyReport, exit_code: int)` for CLI.
- Consumes: scan engine, baseline loader, diff, anti-cheat events.

- [ ] **Step 1: Write failing end-to-end classification tests**

Assert before/after fixtures yield `FIXED`, `STILL_OPEN`, `NEW`, and `CHEATED`; line-shifted findings remain `STILL_OPEN`; a removed secret replaced by suppression is `CHEATED`; every output status is counted once; anti-cheat always returns exit 1; malformed baseline raises a configuration error.

```python
assert {item.status for item in report.findings} == set(VerifyStatus)
assert result.exit_code == 1
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/test_verify_report.py -v`  
Expected: FAIL because verification assembly is absent.

- [ ] **Step 3: Implement matching, classification, and scorecard**

Match by fingerprint first then rule/path/overlap, build synthetic findings for untied cheat events, aggregate scorecard counts, preserve deterministic order, and produce a serializable `VerifyReport`. No report writes occur here.

- [ ] **Step 4: Verify**

Run: `pytest tests/test_verify_report.py -v`  
Expected: PASS with all four statuses and correct scorecard counts.

- [ ] **Step 5: Commit**

```bash
git add src/vibecheck/verify.py tests/test_verify_report.py tests/fixtures/verify/before-after
git commit -m "add anti-cheat verification classification"
```

## 2C — MCP, Exports, and CI

### Task 23: Implement deterministic SARIF 2.1.0 export

**Files:**
- Create: `src/vibecheck/export/__init__.py`, `src/vibecheck/export/sarif.py`, `src/vibecheck/schemas/scan-report.schema.json`, `verify-report.schema.json`
- Create: `tests/test_sarif.py`
- Fixtures: `tests/fixtures/mcp/{scan-report.json,verify-report.json}`

**Interfaces:**
- Produces: `to_sarif(report: ScanReport | VerifyReport) -> dict[str, JsonValue]`, JSON schemas.
- Consumes: model serialization and rule metadata only.

- [ ] **Step 1: Write failing SARIF tests**

Assert `$schema`, `version == "2.1.0"`, canonical `ruleId`, sorted rule descriptors/index, severity mapping, relative `uri`, no absolute root/snippet, verify properties, incomplete invocation notifications, strict JSON Schema validation, and exact repeat serialization.

```python
assert sarif["version"] == "2.1.0"
assert sarif["runs"][0]["results"][0]["ruleId"] == "vibecheck.secrets.hardcoded"
assert str(root) not in json.dumps(sarif)
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/test_sarif.py -v`  
Expected: FAIL because exporter/schema files are absent.

- [ ] **Step 3: Implement the frozen mapping**

Implement §6.9 exactly, including rule descriptors, physical regions, properties, scanner notifications, deterministic ordering, and no source region. Write strict Draft 2020-12 schemas matching §6.8.

- [ ] **Step 4: Verify schema and mapping**

Run: `pytest tests/test_sarif.py -v`  
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/vibecheck/export/__init__.py src/vibecheck/export/sarif.py src/vibecheck/schemas tests/test_sarif.py tests/fixtures/mcp
git commit -m "add SARIF and report schemas"
```

### Task 24: Implement the smart prompt bundle

**Files:**
- Create: `src/vibecheck/export/prompt_bundle.py`
- Create: `tests/test_prompt_bundle.py`
- Fixture: `tests/fixtures/mcp/{bundle-report.json,hostile-bundle-report.json}`

**Interfaces:**
- Produces: `render_prompt_bundle(report: ScanReport) -> str`, `write_prompt_bundle(report, path) -> None`.
- Consumes: typed report and redacted data only.

- [ ] **Step 1: Write failing bundle tests**

Assert fix-now precedes fix-soon, minor is omitted, file dependency-layer order is exact, redacted snippets only, generated fence exceeds hostile backticks, prompt injection text stays inside data fences, exact file/line targets, and anti-cheat instructions appear once.

```python
assert bundle.index("### fix_now") < bundle.index("### fix_soon")
assert "minor" not in bundle
assert generated_fence_length > longest_backtick_run(malicious_source)
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/test_prompt_bundle.py -v`  
Expected: FAIL because module is absent.

- [ ] **Step 3: Implement deterministic grouping and fencing**

Implement the four-section format in §6.10, layer classification, stable sorting, fence calculation, control-character stripping, exact target references, and an internal redaction assertion. Writer uses atomic UTF-8 writes.

- [ ] **Step 4: Verify**

Run: `pytest tests/test_prompt_bundle.py -v`  
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/vibecheck/export/prompt_bundle.py tests/test_prompt_bundle.py tests/fixtures/mcp/bundle-report.json tests/fixtures/mcp/hostile-bundle-report.json
git commit -m "add dependency-ordered prompt bundles"
```

### Task 25: Implement the stdio MCP JSON-RPC transport

**Files:**
- Create: `src/vibecheck/mcp_server.py`
- Create: `tests/test_mcp_protocol.py`

**Interfaces:**
- Produces: `serve(stdin, stdout, stderr, *, dispatcher) -> None`, `main() -> None`; `initialize`, `ping`, `tools/list`, `tools/call`.
- Consumes: newline-delimited JSON-RPC only.

- [ ] **Step 1: Write failing subprocess protocol tests**

Assert silent import; initialize protocol negotiation; ping; unknown method `-32601`; invalid JSON/params `-32700/-32602`; 1 MiB frame rejection; stdout contains only response frames; logger output goes to stderr; EOF exits cleanly.

```python
assert proc.stdout.read().startswith(b'{"jsonrpc":"2.0"')
assert b"log" not in proc.stdout
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/test_mcp_protocol.py -v`  
Expected: FAIL because the server is absent.

- [ ] **Step 3: Implement protocol framing and isolation**

Implement strict line framing, size limits, request/notification distinction, JSON-RPC error codes, protocol-version negotiation, tool-list caching, and dispatch injection. No source import or stdout logging.

- [ ] **Step 4: Verify**

Run: `pytest tests/test_mcp_protocol.py -v`  
Expected: PASS with zero non-protocol stdout.

- [ ] **Step 5: Commit**

```bash
git add src/vibecheck/mcp_server.py tests/test_mcp_protocol.py
git commit -m "add isolated MCP stdio server"
```

### Task 26: Implement MCP tools and strict schemas

**Files:**
- Create: `src/vibecheck/mcp_tools.py`
- Create: `tests/test_mcp_tools.py`
- Fixtures: `tests/fixtures/mcp/project/`, `legacy-baseline.json`

**Interfaces:**
- Produces: the five tools and exact schemas in §6.11.
- Consumes: scan, verification, rules, package, and readiness services.

- [ ] **Step 1: Write failing tool tests**

Validate required/optional/extra fields; `offline=True` is enforced; exactly one verify source; invalid path/schema returns `isError`; response `structuredContent` matches the typed report; scanner stderr secrets are absent; scan never writes target files.

```python
assert response["structuredContent"]["report"]["schema_version"] == "2.0"
assert bad_response["isError"] is True
assert not (project / "vibecheck-report.html").exists()
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/test_mcp_tools.py -v`  
Expected: FAIL because tool handlers are absent.

- [ ] **Step 3: Implement handlers and response envelope**

Validate JSON Schema manually at the boundary, invoke trusted services directly, map operational errors to redacted `isError`, return canonical text plus structured content and exit code, and never render HTML in the server.

- [ ] **Step 4: Verify**

Run: `pytest tests/test_mcp_tools.py -v`  
Expected: PASS for all five tools and invalid inputs.

- [ ] **Step 5: Commit**

```bash
git add src/vibecheck/mcp_tools.py tests/test_mcp_tools.py tests/fixtures/mcp/project tests/fixtures/mcp/legacy-baseline.json
git commit -m "add strict VibeCheck MCP tools"
```

### Task 27: Add CI action, example workflow, and client docs

**Files:**
- Create: `action.yml`, `.github/workflows/vibecheck-example.yml`, `docs/mcp.md`, `docs/ci.md`
- Create: `src/vibecheck/export/markdown.py`, `tests/test_markdown.py`

**Interfaces:**
- Produces: `render_pr_comment(report) -> str`; composite GitHub Action and an example PR scan/SARIF/comment workflow; exact MCP config snippets for Claude Code, Cursor, OpenCode, and Windsurf.
- Consumes: CLI/JSON/MCP frozen surfaces.

- [ ] **Step 1: Write failing Markdown tests**

Assert completeness banner, severity totals, fixed/cheated counts, escaped HTML/backticks, no secrets, and stable output. Validate action/workflow YAML by parsing only (never executing) and assert the commands use explicit outside-repo output paths.

```python
assert "DO NOT DEPLOY — CRITICAL LEAKS" in markdown
assert "<script>" not in markdown
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/test_markdown.py -v`  
Expected: FAIL because the renderer is absent.

- [ ] **Step 3: Implement CI artifacts and docs**

Create the composite Action with inputs `path`, `offline`, `fail-on`, `sarif`, and `report`; upload examples, exit-code propagation, and PR comments using artifact outputs. Document each MCP client command as `vibecheck mcp` and state that stdout is protocol-only.

- [ ] **Step 4: Verify**

Run: `pytest tests/test_markdown.py -v`  
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add action.yml .github/workflows/vibecheck-example.yml docs/mcp.md docs/ci.md src/vibecheck/export/markdown.py tests/test_markdown.py
git commit -m "add CI workflow and MCP client documentation"
```

## 2D — Optional Semantic AI Review

### Task 28: Implement redacted AI file selection and dry-run

**Files:**
- Create: `src/vibecheck/ai/__init__.py`, `settings.py`, `selection.py`, `prompts.py`
- Create: `tests/test_ai_settings.py`, `tests/test_ai_selection.py`
- Fixtures: `tests/fixtures/ai/{project-secret.py,settings.json}`

**Interfaces:**
- Produces: `AISettings`, `settings_from_env`, `SelectedFile`, `select_files(report, files, max_files)`, `render_messages(settings, selected) -> list[dict[str,str]]`, dry-run description.
- Consumes: `ScanReport`, `FileIndex`, redaction.

- [ ] **Step 1: Write failing selection/privacy tests**

Assert deterministic priority ordering and cap; no secret appears in messages or dry-run; no network import occurs; dry-run succeeds with no key; all three env vars are required for network; oversize/binary files are excluded; injected text remains data-fenced.

```python
assert selected == sorted(selected, key=selection_key)
assert raw_secret not in json.dumps(messages)
assert dry_run.network_calls == 0
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/test_ai_settings.py tests/test_ai_selection.py -v`  
Expected: FAIL because the AI package is absent.

- [ ] **Step 3: Implement selection, redaction, and prompts**

Prioritize auth, secrets, supply chain, BaaS, then quality among actionable findings; sort by path/line; cap files; redact each finding and source; impose prompt byte/token estimate; label target data untrusted; produce a JSON-array response contract.

- [ ] **Step 4: Verify**

Run: `pytest tests/test_ai_settings.py tests/test_ai_selection.py -v`  
Expected: PASS, including dry-run with no API key.

- [ ] **Step 5: Commit**

```bash
git add src/vibecheck/ai/__init__.py src/vibecheck/ai/settings.py src/vibecheck/ai/selection.py src/vibecheck/ai/prompts.py tests/test_ai_settings.py tests/test_ai_selection.py tests/fixtures/ai
git commit -m "add redacted AI selection and dry run"
```

### Task 29: Implement the stdlib provider client and result validation

**Files:**
- Create: `src/vibecheck/ai/client.py`, `src/vibecheck/ai/reviewer.py`
- Create: `tests/test_ai_client.py`, `tests/test_ai_reviewer.py`
- Fixtures: `tests/fixtures/ai/{response-valid.json,response-fenced.txt,response-bad.json}`

**Interfaces:**
- Produces: `AIReviewer.review(report, files, *, dry_run) -> tuple[list[Finding], AIScanStatus]`, `OpenAICompatibleClient.complete(messages) -> str`.
- Consumes: standard-library `urllib`; no redirects outside configured origin; strict response parser.

- [ ] **Step 1: Write failing mocked-HTTP tests**

Assert exact URL/method/model payload, no redirect following, timeout/cancel limits, provider failure returning static report with `AIState.FAILED`, valid/fenced JSON parsing, malformed candidate rejection/downgrade, localization to existing files, and redaction of API key in every error.

```python
assert status.status is AIState.FAILED
assert "sk-secret" not in status.reason
assert all(f.line is not None and f.file is not None for f in findings)
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/test_ai_client.py tests/test_ai_reviewer.py -v`  
Expected: FAIL because the client/reviewer are absent.

- [ ] **Step 3: Implement transport and closed response schema**

Use `urllib.request` with no ambient proxy credential processing beyond standard env behavior, fixed headers, max response bytes, no automatic retry, strict JSON object extraction, and closed candidate keys. Require an existing root file and valid bounded line; create redacted findings with tool `ai`, generated canonical IDs, severity at most `fix_soon`, and confidence at most `low`.

- [ ] **Step 4: Verify**

Run: `pytest tests/test_ai_client.py tests/test_ai_reviewer.py -v`  
Expected: PASS with all network mocked.

- [ ] **Step 5: Commit**

```bash
git add src/vibecheck/ai/client.py src/vibecheck/ai/reviewer.py tests/test_ai_client.py tests/test_ai_reviewer.py tests/fixtures/ai/response-valid.json tests/fixtures/ai/response-fenced.txt tests/fixtures/ai/response-bad.json
git commit -m "add safe AI client and validated findings"
```

### Task 30: Connect AI review without weakening static policy

**Files:**
- Modify: `src/vibecheck/ai/reviewer.py`, `src/vibecheck/ai/__init__.py`
- Create: `tests/test_ai_integration.py`

**Interfaces:**
- Produces: engine-compatible reviewer and dry-run payload serialization.
- Consumes: `run_scan`, merge priority, CLI dry-run flag.

- [ ] **Step 1: Write failing integration tests**

Assert AI findings pass through normal redaction/merge and cannot displace static findings; AI cannot remove or downgrade static results/readiness; `--ai-dry-run` prints exact selected file count/token estimate and writes no output; `--ai --offline` is rejected before a provider call.

```python
assert report.readiness == static_report.readiness
assert all(f.tool == "vibecheck" for f in merged)
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/test_ai_integration.py -v`  
Expected: FAIL on missing engine hookup.

- [ ] **Step 3: Implement the final review hook**

Invoke the reviewer only after static scan, merge AI findings through the canonical adapter path, and compute readiness from the unchanged static findings. Return structured dry-run metadata; do not call the network from any dry-run branch.

- [ ] **Step 4: Verify**

Run: `pytest tests/test_ai_integration.py -v`  
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/vibecheck/ai/reviewer.py src/vibecheck/ai/__init__.py tests/test_ai_integration.py
git commit -m "integrate opt-in AI review safely"
```

## 2E — Reports, Doctor, Packaging, and DX

### Task 31: Implement `doctor`

**Files:**
- Create: `src/vibecheck/doctor.py`
- Create: `tests/test_doctor.py`
- Fixture: `tests/fixtures/report/doctor-missing.json`

**Interfaces:**
- Produces: `ScannerInventory`, `DoctorReport`, `collect_doctor_report(root, config) -> DoctorReport`, JSON serializer.
- Consumes: binary resolution, version probes, built-in fallback metadata.

- [ ] **Step 1: Write failing tests**

Assert all seven external tools plus npm appear, installed versions are bounded, missing tools map to concrete fallback rule IDs, OS-specific commands are correct for Linux/macOS/Windows, probes time out after 2 seconds, JSON contains no absolute secrets, and missing tools still return a successful doctor response.

```python
assert {item.name for item in report.scanners} == EXTERNAL_NAMES | {"npm"}
assert report.scanners[0].fallback_rule_ids
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/test_doctor.py -v`  
Expected: FAIL because doctor module is absent.

- [ ] **Step 3: Implement inventory and fallback map**

Probe binaries without a shell, parse only a short version line, emit platform commands, list built-in coverage from `rules.py`, and redact errors. Doctor never scans target files or accesses the network.

- [ ] **Step 4: Verify**

Run: `pytest tests/test_doctor.py -v`  
Expected: PASS with mocked platform/tool table.

- [ ] **Step 5: Commit**

```bash
git add src/vibecheck/doctor.py tests/test_doctor.py tests/fixtures/report/doctor-missing.json
git commit -m "add truthful scanner doctor"
```

### Task 32: Replace HTML with the escaped interactive report

**Files:**
- Replace: `src/vibecheck/report/html.py`
- Modify: `tests/test_report_html.py` (migrate 8 existing cases)
- Create: `tests/test_report_xss.py`
- Fixtures: `tests/fixtures/report/{scan-report.json,hostile-scan-report.json}`

**Interfaces:**
- Produces: `render_html(report: ScanReport | VerifyReport) -> str`.
- Consumes: serialized redacted models only.

- [ ] **Step 1: Write failing rendering and XSS tests**

Migrate all 8 existing HTML assertions and add filenames/snippets containing `</script><script>alert(1)</script>`, U+2028/U+2029, quotes, backticks, ANSI bytes, and prompt injection. Assert self-contained resources, CSP, three readiness labels, filter controls, priority/file grouping toggle, copy buttons, theme toggle, verify scorecard, and `html.escape`/safe JSON encoding.

```python
assert "<script>alert(1)</script>" not in rendered
assert "https://cdn" not in rendered
assert "READY TO SHIP" in ready_rendered
assert "DO NOT DEPLOY — CRITICAL LEAKS" in leaked_rendered
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/test_report_html.py tests/test_report_xss.py -v`  
Expected: FAIL because the renderer still expects a finding list.

- [ ] **Step 3: Implement one typed escaped renderer**

Use `html.escape(..., quote=True)` for every value and escape `<`, U+2028/U+2029 in embedded JSON. Render server-side cards and use `textContent` for dynamic JS strings. Add accessible buttons/status/focus, inline CSS variables and vanilla JS, no external requests, readiness banner, filters/search, grouping, copy actions, anti-cheat section, and a strict CSP meta tag.

- [ ] **Step 4: Verify all 8 migrated plus hostile cases**

Run: `pytest tests/test_report_html.py tests/test_report_xss.py --collect-only -q`  
Expected: at least 8 migrated cases are present. Run without `--collect-only`; expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/vibecheck/report/html.py tests/test_report_html.py tests/test_report_xss.py tests/fixtures/report
git commit -m "replace HTML with escaped interactive report"
```

### Task 33: Implement terminal and canonical JSON renderers

**Files:**
- Replace: `src/vibecheck/report/text.py`, `src/vibecheck/report/__init__.py`
- Create: `src/vibecheck/report/json.py`, `tests/test_report_text.py`, `tests/test_report_json.py`
- Fixtures: `tests/fixtures/report/{scan-report.json,verify-report.json}`

**Interfaces:**
- Produces: `render_report(report, *, console=None) -> None`, `render_verify_report(report, *, console=None) -> None`, `report_to_json(report) -> str`, `verify_to_json(report) -> str`.
- Consumes: models only.

- [ ] **Step 1: Write failing terminal/JSON tests**

Assert unexpected Rich markup such as `[link=file:///etc/passwd]x[/link]` and control bytes render literally as data; summaries match models; JSON is valid, schema-versioned, key-stable, and never includes raw scanner paths/secrets.

```python
assert "link=" in captured_plain_text
assert json.loads(report_to_json(report))["schema_version"] == "2.0"
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/test_report_text.py tests/test_report_json.py -v`  
Expected: FAIL on v2 report signatures.

- [ ] **Step 3: Implement markup-safe presentation**

Use Rich `Text` objects with markup disabled, sanitize C0 controls, show scanner completeness prominently, show readiness and verify scorecard, and serialize directly through `model_to_dict`. Keep one exported `report/__init__.py` surface.

- [ ] **Step 4: Verify**

Run: `pytest tests/test_report_text.py tests/test_report_json.py -v`  
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/vibecheck/report/text.py src/vibecheck/report/__init__.py src/vibecheck/report/json.py tests/test_report_text.py tests/test_report_json.py tests/fixtures/report
git commit -m "add safe terminal and JSON renderers"
```

### Task 34: Finalize packaging, Docker, README, and changelog

**Files:**
- Modify: `pyproject.toml`, `README.md`
- Create: `Dockerfile`, `CHANGELOG.md`, `docs/architecture.md`
- Create: `tests/test_packaging.py`

**Interfaces:**
- Produces: installable `vibecheck` v2.0.0 with core dependencies unchanged; optional `dev`, `ai`, and `mcp` groups (the latter two require no packages); multi-stage Python+Node+7-scanner Docker image; complete docs.
- Consumes: fixed CLI/MCP/report surfaces.

- [ ] **Step 1: Write failing packaging/docs tests**

Assert `requires-python`, only Click/Rich core dependencies, script entrypoint, package data for rules/schemas/typosquat data, README commands matching Click, no claim that offline runs network scanners, five sample projects listed correctly, Docker has non-root runtime user and pinned tool installs.

```python
assert project["dependencies"] == ["click==8.1.8", "rich==13.9.4"]
assert main["version"] == "2.0.0"
assert "## 30-second quickstart" in readme
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/test_packaging.py -v`  
Expected: FAIL on v1 metadata/package data.

- [ ] **Step 3: Update distribution and documentation**

Package all data under `vibecheck`; raise version to 2.0.0; document `uvx`, Docker, MCP, GitHub Action, built-in/external coverage, architecture diagram, HTML preview, three AI env vars, and compatibility changes. Build Docker multi-stage with Python 3.11, Node 20, and pinned Ruff/Bandit/pip-audit/Semgrep/Gitleaks/ESLint/npm-audit tool versions; run as a non-root user.

- [ ] **Step 4: Verify**

Run: `pytest tests/test_packaging.py -v`  
Expected: PASS; `python -m build` (if build frontend is available) creates sdist/wheel containing rule/schema/data files.

- [ ] **Step 5: Commit**

```bash
git add pyproject.toml README.md Dockerfile CHANGELOG.md docs/architecture.md tests/test_packaging.py
git commit -m "package and document VibeCheck v2"
```

# Wave 3 — Integration and Independent Review

### Task 35: Integration-test the CLI and service wiring

**Files:**
- Create: `src/vibecheck/__main__.py`, `tests/e2e/conftest.py`, `tests/e2e/test_cli_scan.py`
- Create: `scripts/verify-v2-release.sh`

**Interfaces:**
- Consumes: all frozen CLI/service commands.
- Produces: module entrypoint and an acceptance script; no feature logic.

- [ ] **Step 1: Write failing subprocess acceptance tests**

Run the installed module path in a subprocess for scan/help/doctor/rules; assert all commands/flags from §6.7 exist, exit codes 0/1/2, no stdout contamination with `--json -`, no default report write, and invalid option removal.

```python
assert run("python -m vibecheck scan", project, "--offline").returncode in (0, 1)
assert run("vibecheck scan", project, "--no-ai").returncode == 2
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/e2e/test_cli_scan.py -v`  
Expected: FAIL if any command callback or plugin import is not wired; report the owning stream.

- [ ] **Step 3: Add module entrypoint and release script**

Add `src/vibecheck/__main__.py` calling `main`. The script runs focused and full pytest, builds both reports outside the repo, validates JSON/SARIF, and stops on the first failure with pipefail.

- [ ] **Step 4: Verify**

Run: `pytest tests/e2e/test_cli_scan.py -v`  
Expected: PASS without modifying stream-owned files.

- [ ] **Step 5: Commit**

```bash
git add src/vibecheck/__main__.py tests/e2e/conftest.py tests/e2e/test_cli_scan.py scripts/verify-v2-release.sh
git commit -m "add v2 CLI acceptance harness"
```

### Task 36: Integration-test all report surfaces

**Files:**
- Create: `tests/e2e/test_exports.py`, `tests/fixtures/integration/mixed-project/`

**Interfaces:**
- Consumes: `--json`, `--sarif`, `--prompt-bundle`, `--out`, MCP JSON.

- [ ] **Step 1: Write failing cross-surface tests**

Scan one fixture with secrets, all severities, missing runners, hostile filenames, and verify mode. Assert JSON schema validity, SARIF validity, prompt ordering, HTML banners, identical canonical findings and IDs across surfaces, and exact fixed-length masks.

```python
assert surface_ids["json"] == surface_ids["html"] == surface_ids["sarif"]
assert raw_secret not in "\n".join(all_outputs)
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/e2e/test_exports.py -v`  
Expected: FAIL until all export owners honor the shared model.

- [ ] **Step 3: Add fixture metadata only; route defects**

Do not patch feature modules. Record the contract mismatch with the owner and rerun after the owner fixes it.

- [ ] **Step 4: Verify**

Run: `pytest tests/e2e/test_exports.py -v`  
Expected: PASS across all surfaces.

- [ ] **Step 5: Commit**

```bash
git add tests/e2e/test_exports.py tests/fixtures/integration/mixed-project
git commit -m "add cross-surface report integration tests"
```

### Task 37: Build the before/after anti-cheat demo

**Files:**
- Create: `tests/e2e/test_cli_verify.py`, `tests/fixtures/integration/verify-before/`, `verify-after/`

**Interfaces:**
- Consumes: `verify --git-base`, `verify --against`, and v1 baseline coercion.

- [ ] **Step 1: Write failing end-to-end verify tests**

Assert the live fixture reports at least one `FIXED` and one `CHEATED`; both baseline forms work; no Git index/ref/status change; JSON/HTML agree on the scorecard; exit code is 1 on cheat even with `--fail-on none`.

```python
assert {"FIXED", "CHEATED"} <= statuses
assert git_tree_hash_before == git_tree_hash_after
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/e2e/test_cli_verify.py -v`  
Expected: FAIL until verification and renderers are fully wired.

- [ ] **Step 3: Add fixture-only changes and route defects**

Construct the before/after repository and baseline artifacts. Do not edit 2B or 2E code from this stream.

- [ ] **Step 4: Verify**

Run: `pytest tests/e2e/test_cli_verify.py -v`  
Expected: PASS, including `--fail-on none` cheat exit 1.

- [ ] **Step 5: Commit**

```bash
git add tests/e2e/test_cli_verify.py tests/fixtures/integration/verify-before tests/fixtures/integration/verify-after
git commit -m "add live anti-cheat verification demo"
```

### Task 38: Run the MCP stdio smoke path

**Files:**
- Create: `tests/e2e/test_cli_mcp.py`

**Interfaces:**
- Consumes: installed `vibecheck mcp`.

- [ ] **Step 1: Write failing subprocess smoke test**

Send initialize, initialized notification, tools/list, and `vibecheck_scan`; assert all five tool schemas, structured scan result, exit behavior, no target writes, and stdout parses as JSON-RPC on every line.

```python
assert [json.loads(line) for line in stdout.splitlines()][-1]["result"]["structuredContent"]["report"]["schema_version"] == "2.0"
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/e2e/test_cli_mcp.py -v`  
Expected: FAIL if CLI MCP command or service wiring is absent.

- [ ] **Step 3: Add only the e2e driver**

Capture stderr separately, enforce timeouts, close stdin for EOF, and report failures to 2C/2E.

- [ ] **Step 4: Verify**

Run: `pytest tests/e2e/test_cli_mcp.py -v`  
Expected: PASS with pure JSON-RPC stdout.

- [ ] **Step 5: Commit**

```bash
git add tests/e2e/test_cli_mcp.py
git commit -m "add MCP stdio smoke test"
```

### Task 39: Run the mocked AI integration path

**Files:**
- Create: `tests/fixtures/integration/ai-server.py`, `tests/e2e/test_cli_ai.py`

**Interfaces:**
- Consumes: `scan --ai`, `--ai-dry-run`, local OpenAI-compatible fake server.

- [ ] **Step 1: Write failing CLI integration tests**

Start a loopback fake server; assert exact redacted request, valid candidate localization, static findings unchanged, server failure fallback, dry-run zero requests, and `--offline` conflict before connection.

```python
assert server.request_count == 1
assert raw_secret not in server.last_body
assert server.request_count == 0  # dry-run
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/e2e/test_cli_ai.py -v`  
Expected: FAIL if AI options/hook are not wired.

- [ ] **Step 3: Add the loopback test server only**

Bind only `127.0.0.1`, log body in memory, set strict timeout, and close cleanly. Route failures to 2D or the CLI owner.

- [ ] **Step 4: Verify**

Run: `pytest tests/e2e/test_cli_ai.py -v`  
Expected: PASS without external network.

- [ ] **Step 5: Commit**

```bash
git add tests/fixtures/integration/ai-server.py tests/e2e/test_cli_ai.py
git commit -m "add mocked AI CLI integration test"
```

### Task 40: Dogfood and verify the release definition of done

**Files:**
- Create: `tests/e2e/test_dogfood.py`

**Interfaces:**
- Consumes: repository source and `scripts/verify-v2-release.sh`.

- [ ] **Step 1: Write failing dogfood assertions**

Run an offline scan of the repository into a temporary outside path. Assert valid JSON/SARIF, zero `fix_now` findings, zero raw secrets, no cache/output file under the repository, no stub markers (`pass`-only/TODO/NotImplementedError) in changed production code, and doctor outputs built-in fallbacks.

```python
assert report["summary"]["fix_now"] == 0
assert not list(repo.rglob("vibecheck-report.html"))
assert doctor["schema_version"]
```

- [ ] **Step 2: Run and verify failure**

Run: `pytest tests/e2e/test_dogfood.py -v`  
Expected: FAIL if any unsupported build artifact, secret, or blocked check remains.

- [ ] **Step 3: Route any real defect to its owner**

Do not relax the test. The owning stream fixes the root cause and this task simply reruns.

- [ ] **Step 4: Run the complete suite and release script**

Run: `python -m pytest tests -v`  
Expected: 100% passed (explicitly justified environment skips allowed only for missing external live binaries); then run `scripts/verify-v2-release.sh`; expected: exit 0.

- [ ] **Step 5: Commit**

```bash
git add tests/e2e/test_dogfood.py
git commit -m "add v2 dogfood release gate"
```

# 3B — Red-Team QA (test-only ownership)

### Task 41: Exercise hostile target and scanner inputs

**Files:**
- Create: `tests/redteam/test_filesystem_attacks.py`, `tests/redteam/test_scanner_attacks.py`, `tests/fixtures/redteam/*`
- Fixture directories: `tests/fixtures/redteam/symlink-project/`, `hostile-scanners/`, `deep-tree/`

**Interfaces:**
- Consumes: public scan and runner/CLI surfaces only.

- [ ] **Step 1: Add failing adversarial tests**

Cover file target, root under `build`, escaping symlink, broken symlink, FIFO, `/dev`-like special path substitute, non-UTF-8, oversized/binary source, symlink output target, malformed/non-UTF-8 scanner JSON, oversized line, outside-root artifact path, timeout child, cancellation, and attempt to write inside target. Assert no outside bytes, no hang beyond guard, bounded memory indicators, redacted errors, and exit 0/1/2 as specified.

```python
assert raw_outside_marker not in combined_output
assert elapsed < 5
assert report["summary"]["incomplete"] is True
```

- [ ] **Step 2: Run and verify expected failures**

Run: `pytest tests/redteam -v`  
Expected: a defect fails at least one attack test before fixes; route each defect to its owner.

- [ ] **Step 3: Re-run after owner fixes and retain all tests**

Do not edit production files in 3B. Add assertions only for the frozen security contract.

- [ ] **Step 4: Verify**

Run: `pytest tests/redteam -v`  
Expected: PASS with no skips except platform-inapplicable FIFO/symlink cases, and those skips must name the platform capability.

- [ ] **Step 5: Commit**

```bash
git add tests/redteam tests/fixtures/redteam
git commit -m "add red-team filesystem and scanner tests"
```

### Task 42: Add hostile content, protocol, and property tests

**Files:**
- Create: `tests/redteam/test_content_injection.py`, `tests/redteam/test_protocols.py`, `tests/redteam/test_fingerprints.py`

**Interfaces:**
- Consumes: model/redaction/merge/report/MCP/AI surfaces.

- [ ] **Step 1: Add failing adversarial and property tests**

Assert HTML/terminal/prompt/Markdown cannot execute filenames or snippets; baseline prompt injection cannot alter schema; MCP rejects extra properties, 1 MiB oversize frames, path traversal, and invalid enum without crashing; redaction is idempotent across all fields; fingerprints survive 1,000 generated line/indent shifts and separate distinct code anchors; merge is order-independent and lossless for unique rules.

```python
assert redact_text(redact_text(value)) == redact_text(value)
assert len({fingerprint_for(shifted) for shifted in variants}) == 1
assert merge_findings(reversed(items)) == merge_findings(items)
```

- [ ] **Step 2: Run and verify expected failures**

Run: `pytest tests/redteam/test_content_injection.py tests/redteam/test_protocols.py tests/redteam/test_fingerprints.py -v`  
Expected: any contract violation fails; route defects to owners.

- [ ] **Step 3: Add fuzz bounds and deterministic seeds**

Use fixed seed `20261226`, at most 1,000 generated cases per property, and assert runtime stays within the normal suite budget. Never generate network access.

- [ ] **Step 4: Verify**

Run: `pytest tests/redteam/test_content_injection.py tests/redteam/test_protocols.py tests/redteam/test_fingerprints.py -v`  
Expected: PASS and deterministic across repeated runs.

- [ ] **Step 5: Commit**

```bash
git add tests/redteam/test_content_injection.py tests/redteam/test_protocols.py tests/redteam/test_fingerprints.py
git commit -m "add content, protocol, and fingerprint red-team tests"
```

# 3C — Independent Reviews (no file writes)

### Task 43: Stage 1 spec-compliance review

**Files:** none; review report returned to `/root`.

**Interfaces:**
- Consumes: directive, architecture, implementation plan, full diff, test output.

- [ ] **Step 1: Map every directive bullet to a task, source file, and passing test**

Record gaps with exact file/line citations. Explicitly check all seven pillars, the 71 migrated tests, four exit codes, five statuses, six new check families, nine retained checks, and every renderer's completeness metadata.

- [ ] **Step 2: Challenge claims with executions**

Run focused commands for any unproven claim: CLI help, JSON/SARIF schemas, verify demo, MCP smoke, offline socket guard, report XSS fixture, and dogfood scan. Do not accept README assertions as evidence.

- [ ] **Step 3: Return a pass/fail list to the coordinator**

Each failure names the owning Wave 1/2 stream. No production file is changed by 3C.

- [ ] **Step 4: Recheck owner fixes**

Rerun only failing checks, then the full suite. Expected: no unresolved spec-compliance failure.

### Task 44: Stage 2 code-quality, security, and release gate

**Files:** none; review report returned to `/root`.

**Interfaces:**
- Consumes: completed code, architecture security model, all test results.

- [ ] **Step 1: Inspect security-critical code paths**

Review symlink/no-follow reads, subprocess argument/env construction, Git invocation, output path resolution, redaction ordering, HTML/terminal escaping, MCP stdout isolation, AI redaction, and cache permissions. Flag any raw value reaching a sink.

- [ ] **Step 2: Run the full quality gate**

Run: `python -m pytest tests -q`  
Expected: 100% passing, with only documented missing-binary live skips. Run `ruff check src tests` if the development tool is installed; expected: no errors in owned source. Run `git diff --check`; expected: clean.

- [ ] **Step 3: Check dead code and placeholders**

Search changed source for `pass`, `TODO`, `FIXME`, `NotImplementedError`, unreachable branches, broad unlogged exception catches, and unused public symbols. Expected: none introduced as placeholders. Legitimate abstract methods or catch blocks require comments explaining why.

- [ ] **Step 4: Confirm repository hygiene**

Run: `git status --short`  
Expected: only intended committed source, tests, docs, fixtures, and configuration; no report/cache/pyc files under the repository.

- [ ] **Step 5: Issue final verdict**

Report separately: spec compliance, code quality, security, unresolved risks, and all commands actually executed. Only a clean pass authorizes completion.
