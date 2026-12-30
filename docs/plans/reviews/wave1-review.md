# VibeCheck v2.0 — Wave 1 Independent Review

- **Worktree:** `/root/vibecheck/.worktrees/wave1`
- **Branch:** `wave1-core`
- **Range reviewed:** `c5365a2..254ee2d` (Wave 1 commits `2d7efea` through `254ee2d`)
- **Requirements reviewed:** `v2-architecture.md` §5–§9, Wave 1 tasks 1–10 in `v2-implementation-plan.md`, and `v2-master-directive.md`
- **Scope note:** Review-only; no product code was modified. This report is the only file added.

## Verification commands

- `python3 -m pytest tests -q` — **235 passed, 1 failed** (`tests/test_report_html.py::test_json_export_contains_every_field`, the expected 2E-owned failure; not counted below).
- `python3 -m pytest <9 migrated legacy files> --collect-only -q` — **63 tests collected**.
- `git diff --check c5365a2..HEAD` — **clean**.
- `ruff check src tests` — **40 errors reported** (several in Wave 1-owned files; see M-01).
- Targeted reproductions confirmed the FIFO hang, offline runner dispatch, cache-in-target write, target-config suppression, unredacted error/path leakage, stale cache key, skipped-readiness behavior, and verify exit calculation crash.

## Stage 1 — Spec Compliance

**Verdict: FAIL**

| Wave 1 task | Status | Assessment |
|---|---|---|
| 1. Models and serialization | PASS | Frozen fields/enums, fp1 fingerprinting, serialization, and legacy coercion match the interface. |
| 2. Universal redaction | FAIL | Redaction does not cover all report fields or CLI error paths; raw secrets can leave through paths and diagnostics (C-05, C-06). |
| 3. Config precedence and validation | FAIL | Precedence works, but target config can place cache data inside the target and raise safety limits without a hard ceiling (C-03, C-08). |
| 4. Ignore and safe snapshot | FAIL | A single-file FIFO target hangs indefinitely; skipped symlinks/special entries do not mark the snapshot incomplete (C-01, I-01). |
| 5. Rules, fingerprints, merge | PASS | Canonical mapping, priority, deterministic merge, and sort order match the frozen contract. |
| 6. Runner protocol | FAIL | Offline scans still dispatch network-capable runners; runners scan the raw root instead of the bounded snapshot and honor target tool config; invalid outside-root paths are accepted as `file=None` (C-02, C-04, I-05). |
| 7. Check protocol and discovery | PASS | Trusted discovery, deterministic sorting, duplicate-name/rule-ID rejection, and context helpers are present. |
| 8. Engine and cache | FAIL | Skipped scanners are not marked incomplete; the cache key collapses duplicate content digests and can serve stale results; target-controlled cache writes violate the read-only invariant (C-02, C-03, C-07, C-08, I-02). |
| 9. CLI and exit codes | FAIL | `--ai`/`--ai-dry-run` are no-ops; verify threshold evaluation raises on `VerifyFinding`; error output is not redacted (I-03, I-04, C-05). |
| 10. Migration of 63 legacy cases | PASS | All 63 cases collect and pass, with only the explicitly excluded 2E failure in the full suite. |

## Stage 2 — Code Quality, Security, and Maintainability

**Verdict: FAIL**

The implementation has sound modular structure and the core tests are useful, but several non-negotiable security and honesty invariants are currently violated. The runner boundary and target-controlled configuration need hardening before Wave 1 can be merged.

## Findings

### Critical

#### C-01 — Single-file FIFO target hangs indefinitely

- **Location:** `src/vibecheck/filesystem.py:169-188`, `src/vibecheck/filesystem.py:267-272`
- **Description:** Directory traversal checks entry type and skips special files, but the single-file-target path goes directly from `target.stat()` to `add_file()` and `os.open()` without confirming `S_ISREG`. Opening a FIFO blocks indefinitely, bypassing the scan deadline.
- **Evidence:** A subprocess invoking `build_file_index()` on a FIFO target did not return and exceeded a 1-second timeout. `_read_bytes()` calls blocking `os.open()` with only `O_RDONLY | O_NOFOLLOW`.
- **Suggested fix:** Apply `lstat`/`fstat` type validation before opening any target, reject non-regular target files with a warning and `incomplete=True`, and add a FIFO-target regression test with a hard subprocess timeout.

#### C-02 — `--offline` still dispatches network-capable scanners

- **Location:** `src/vibecheck/engine.py:480-487`, `src/vibecheck/runners/pip_audit.py:143-181`, `src/vibecheck/runners/npm_audit.py:156-180`
- **Description:** `run_scan()` schedules every default runner without checking `effective.offline`. `pip-audit` and `npm audit` both keep returning `applicability() == None` when `config.offline` is true, so they launch and can make outbound requests.
- **Evidence:** With `config.offline=True`, a project containing `requirements.txt` and `package-lock.json` still produced `None` from both runners' `applicability()` methods. By inspection, neither runner nor the engine performs an offline check before `run_tool()`.
- **Suggested fix:** Make offline behavior an explicit engine-level or runner-level gate, return a `SKIPPED` status with reason `offline mode`, and add a test that mocks `subprocess.Popen` and proves zero network-capable processes are launched under `--offline`.

#### C-03 — Target config can write cache data inside the scanned repository

- **Location:** `src/vibecheck/config.py:271-273`, `src/vibecheck/cache.py:197-203`, `src/vibecheck/engine.py:169-176`
- **Description:** `scan.cache_dir` from a target-root `vibecheck.toml` is accepted and passed directly to `CacheStore`. A target can point it back inside the target, causing VibeCheck to create files in the scanned repository during an ordinary scan, violating the read-only invariant.
- **Evidence:** A temporary target containing `cache_dir = "<target>/.vibecheck-cache"` caused a cache JSON file to be created inside that target after `run_scan()`.
- **Suggested fix:** Reject any resolved cache directory inside the target and disallow target-root configuration from changing the cache location; only allow an explicit CLI/env cache path that resolves outside the target. Add a regression test asserting a scan leaves the target tree byte-for-byte unchanged.

#### C-04 — External runners bypass the bounded snapshot and honor target tool config

- **Location:** `src/vibecheck/runners/base.py:414-418`, `src/vibecheck/runners/ruff.py:188-195`, `src/vibecheck/runners/gitleaks.py:126-145`
- **Description:** `scan_targets()` gives scanners the whole directory (or target file) rather than the snapshot's allowed file list. This exposes ignored files, symlinks, oversized/binary files, and target-specific configurations to external tools. The Ruff adapter also omits `--isolated`, so a target `ruff.toml` can suppress findings.
- **Evidence:** With an `app.py` containing an unused import (`F401`), the runner returned one finding without config; adding `ruff.toml` with `exclude = ["app.py"]` changed the result to `ScannerState.RAN` with zero findings. The same root-target pattern is used by the other directory scanners.
- **Suggested fix:** Feed only validated snapshot paths to external tools, apply isolated/bundled configuration flags (e.g. `ruff --isolated`), and reject findings whose paths are outside the snapshot. Add tests proving target config cannot suppress findings and ignored/symlink files are not scanned.

#### C-05 — CLI error paths print unredacted exception text

- **Location:** `src/vibecheck/cli.py:349-352`, `src/vibecheck/cli.py:424-432`, `src/vibecheck/ignore.py:194-198`
- **Description:** Scan and verify failures are printed directly with `_fail(f"...: {error}")`. Configuration and ignore-pattern errors can contain raw target-controlled text, including credential-shaped strings, and bypass the shared redactor.
- **Evidence:** A target `.vibecheckignore` containing an invalid pattern built around an AWS-shaped fixture token produced an exit-2 message on stderr containing the raw token. The token was present in `stdout + stderr`.
- **Suggested fix:** Run every user-visible exception message through `redact_text()` (and cap its length) before printing; avoid including raw config values in errors. Add CLI regression tests for invalid patterns/configs containing secret-shaped values.

#### C-06 — Report paths and identity fields are not redacted

- **Location:** `src/vibecheck/redaction.py:255-264`, `src/vibecheck/engine.py:513-521`
- **Description:** `redact_finding()` redacts only five free-text fields (`title`, `snippet`, `plain_explanation`, `what_could_happen`, `fix_prompt`). `file`, `symbol`, `rule`, `canonical_rule_id`, `tool`, and `id` remain raw, and the final `ScanReport.target` is copied directly from user input. A secret embedded in a filename or target path therefore leaks into reports.
- **Evidence:** Scanning a directory named with an AWS-shaped fixture token preserved the token verbatim in `ScanReport.target`. A finding whose `file`/`symbol` carried such a token would likewise retain it because `redact_finding()` does not touch those fields.
- **Suggested fix:** Perform a final redaction pass over every serialized report string, including `target`, `profile`, `file`, `symbol`, rule identity fields, and statuses, and write tests that put a credential-shaped filename in both a finding and the scanned path.

#### C-07 — Skipped scanners do not mark the scan incomplete or block readiness

- **Location:** `src/vibecheck/engine.py:502-508`, `src/vibecheck/engine.py:356-386`
- **Description:** The engine counts `MISSING`, `FAILED`, and `TIMED_OUT` as incomplete but omits `SKIPPED` (and `output_truncated`). A scan can therefore display `READY TO SHIP` while a requested scanner was skipped.
- **Evidence:** A fake runner returning `ScannerState.SKIPPED` with reason `not applicable` produced `summary.incomplete == False` and `DeployState.READY_TO_SHIP`.
- **Suggested fix:** Include skipped and truncated coverage in the incomplete calculation per the frozen semantics; add a focused test with only a skipped runner and assert incomplete readiness and a clear reason.

#### C-08 — Target configuration can disable resource limits; config/ignore reads are unbounded

- **Location:** `src/vibecheck/config.py:257-268`, `src/vibecheck/config.py:210-216`, `src/vibecheck/ignore.py:213-219`
- **Description:** Numeric safety limits are only checked against a minimum of zero; there are no upper bounds. A target can set `max_files`, `max_file_bytes`, `max_total_file_bytes`, or `max_scanner_output_bytes` to enormous values. In addition, `vibecheck.toml` and `.vibecheckignore` are read completely into memory before any cap is applied.
- **Evidence:** A target TOML setting `max_file_bytes = 10**18` loads without error. Neither `_load_toml()` nor the ignore loader limits file size before `read_text()`/`read_bytes()`.
- **Suggested fix:** Enforce hard maximum limits (or ignore upward limit overrides from untrusted target config) and bound config/ignore-file reads. Add tests for oversized config and ignore files as well as out-of-range cap values.

### Important

#### I-01 — Skipped symlinks, special files, and unreadable entries do not set `incomplete`

- **Location:** `src/vibecheck/filesystem.py:200-225`
- **Description:** The traversal warns and skips symlinks, special files, and unreadable entries but leaves `self.incomplete` false. An ordinary scan can claim to be complete while silently excluding target content.
- **Evidence:** Building an index over a directory containing an escaping symlink or FIFO produced `warnings` containing `skipped a symbolic link` / `skipped a special file`, but `index.incomplete == False`.
- **Suggested fix:** Set `incomplete = True` for any skipped content that prevents full coverage, and add assertions to the symlink, FIFO, unreadable-directory, and read-error tests.

#### I-02 — Cache key collapses duplicate file digests and can return stale findings

- **Location:** `src/vibecheck/cache.py:59-70`, `src/vibecheck/filesystem.py:109-120`
- **Description:** `cache_key()` and `FileIndex.digest_for()` use `set(file_digests)`. Adding or removing a file whose contents duplicate another file leaves the cache key unchanged, so cached findings can omit a newly added file or reference a removed file.
- **Evidence:** A first scan of `a.py` cached one finding. After adding `b.py` with identical bytes, the second scan hit the cache (`CACHED`) and returned only the `a.py` finding.
- **Suggested fix:** Preserve multiplicity in the sorted digest list (`sorted(file_digests)`) and include opaquely hashed relative paths if moves must invalidate results. Add the duplicate-file regression test.

#### I-03 — `--ai` and `--ai-dry-run` are dead no-ops

- **Location:** `src/vibecheck/cli.py:335-350`, `src/vibecheck/engine.py:524-526`
- **Description:** The CLI stores `ai_requested`/`ai_dry_run` only in `ScanOverrides` during `load_config()`, then calls `run_scan(path, config=config)` without passing `overrides` or an AI reviewer. The engine's AI branch requires `overrides.ai_requested`, so it is never entered.
- **Evidence:** `scan <target> --offline --ai-dry-run --fail-on none --json -` returned `ai.requested == False`, `ai.dry_run == False`, and `ai.status == "disabled"`.
- **Suggested fix:** Preserve the AI request flags in the effective config or pass the original overrides to `run_scan`, lazy-import/wire the Wave 2 reviewer, and assert dry-run output reports the request and performs no network call.

#### I-04 — Verify threshold calculation crashes on `VerifyFinding` records

- **Location:** `src/vibecheck/cli.py:224-233`
- **Description:** `_exit_code_for()` accesses `finding.severity` directly. `VerifyReport.findings` contains `VerifyFinding` objects whose severity is under `.finding.severity`, so any verify run with a non-`none` threshold raises `AttributeError`.
- **Evidence:** Calling `_exit_code_for()` with a `VerifyReport` containing a `STILL_OPEN` `VerifyFinding` raised `AttributeError: 'VerifyFinding' object has no attribute 'severity'`.
- **Suggested fix:** Make the exit calculation type-aware (`getattr(finding, "finding", finding).severity`) or provide a shared threshold helper on both report types, and test verify exit code 0/1.

#### I-05 — Outside-root scanner findings are accepted with `file=None`

- **Location:** `src/vibecheck/runners/base.py:211-246`, `src/vibecheck/runners/gitleaks.py:52-108`, `src/vibecheck/runners/semgrep.py:112-159`, `src/vibecheck/runners/ruff.py:136-163`, `src/vibecheck/runners/eslint.py:105-159`
- **Description:** Parsers use `relative_path()`, which converts an outside-root or non-string path to `None`, then still construct a `Finding` with `file=None`. `_validate_finding()` only rejects a non-`None` invalid path, so a hostile scanner can inject global findings rather than failing closed.
- **Evidence:** `_parse_gitleaks_output('/tmp/project', ...)` with `File='/etc/passwd'` returned one finding with `file=None`; `_validate_finding()` accepted it.
- **Suggested fix:** Treat a missing/outside path as a parser error for path-bearing findings (or reject the whole result), rather than silently making it global; add adversarial parser tests for each adapter.

#### I-06 — Fingerprints and IDs are derived from raw secret snippets before redaction

- **Location:** `src/vibecheck/models.py:204-225`, `src/vibecheck/runners/base.py:246`, `src/vibecheck/redaction.py:255-264`
- **Description:** Bandit/Semgrep parsers create `Finding` objects with raw snippets, so `__post_init__` computes the fingerprint and ID from the unmasked secret. `redact_finding()` later replaces only the display fields and preserves the raw-derived fingerprint. For low-entropy secrets, the published fingerprint is an offline dictionary oracle.
- **Evidence:** Redacting a finding with a raw snippet preserved `red.fingerprint == raw.fingerprint` while `red.snippet` was masked; the masked-derived fingerprint was different.
- **Suggested fix:** Redact the snippet before constructing the final `Finding`, or clear/recompute `fingerprint` and `id` inside `redact_finding()` so identity never hashes raw secret material. Add a regression test that a raw and masked equivalent produce the same safe identity.

### Minor

#### M-01 — `ruff check src tests` fails on Wave 1-owned files

- **Location:** examples: `src/vibecheck/checks/__init__.py:54`, `src/vibecheck/checks/__init__.py:85`, `src/vibecheck/engine.py:24`, `src/vibecheck/config.py:187`, `tests/test_engine.py:11`
- **Description:** The repository quality gate reports 40 ruff findings, including unused imports, import-order violations, unsorted `__all__`, `B009`, `TRY004`, and `F841` in files changed by Wave 1. Some findings are in pre-existing legacy modules/fixtures, but the Wave 1-owned files still produce actionable style violations.
- **Evidence:** `ruff check src tests` returned exit code 1 with 40 findings.
- **Suggested fix:** Run Ruff over the Wave 1-owned source/test paths and fix the introduced findings; rerun the full gate before integration.

## Finding summary

- **Critical:** 8
- **Important:** 6
- **Minor:** 1
- **Total:** 15

## MERGE BLOCKED: yes

---

## Round 2 re-review — fix commit `c41271e`

**Scope:** Scoped verification of the 15 findings above against `254ee2d..c41271e` and the updated worktree. No product code was modified during this re-review.

### Verification commands

- `python3 -m pytest tests -q` — **271 passed, 1 failed** (`tests/test_report_html.py::test_json_export_contains_every_field`, the expected 2E-owned failure).
- `ruff check src tests` — **6 findings**, all in pre-existing 2A/2E-owned files outside this fix.
- `git diff --check 254ee2d..c41271e` — **clean**.
- Targeted spot checks passed for FIFO targets, cache-in-target rejection, Ruff target-config isolation, secret-shaped path redaction, skipped-scanner incompleteness, verify threshold handling, outside-root rejection, and fingerprint recomputation.

### Per-finding status

| Finding | Status | Verification |
|---|---|---|
| C-01 | **FIXED** | `_IndexBuilder.scan()` and `add_file()` now require `S_ISREG`; `_read_bytes()` uses `O_NONBLOCK`. FIFO and special-file regression tests pass and no longer hang. |
| C-02 | **FIXED** | `PipAuditRunner` and `NpmAuditRunner` declare `requires_network` and return `offline mode` applicability; the engine also gates them before launch. The mocked subprocess test confirms zero launches offline. |
| C-03 | **FIXED** | Implicit target config rejects `cache_dir`; `run_scan()` rejects any resolved cache directory inside the target before scanning. Target-tree immutability and rejection tests pass. |
| C-04 | **FIXED** | Adapters now receive only snapshot files via `scanner_targets()` (or a private mirror for Gitleaks/large graphs), and target config is isolated (`--isolated`, bundled/explicit configs, no inline/ignore config for ESLint). Ruff suppression and ignored-file tests pass. |
| C-05 | **FIXED** | `_fail()` and `_usage()` apply `redact_text()` with a length cap. CLI tests confirm secret-shaped invalid ignore patterns and config keys are absent from output. |
| C-06 | **FIXED** | `redact_finding()` now covers file, symbol, rule, tool, canonical ID, and every user-facing text field; `redact_scan_report()` performs a final pass over target, profile, findings, statuses, readiness, and AI metadata. Path-redaction test passes. |
| C-07 | **FIXED** | `run_scan()` now treats `SKIPPED` and `output_truncated` statuses as incomplete and updates readiness accordingly. Skipped-only regression test passes. |
| C-08 | **FIXED** | Config and ignore reads are bounded; scan size limits have hard ceilings and cannot be raised by implicit target config. Oversized-config, ceiling, and target-config tests pass. |
| I-01 | **FIXED** | Skipped symlinks, special files, unreadable entries/directories, and failed opens now set `incomplete = True`. Regression tests cover each path. |
| I-02 | **FIXED** | `cache_key()` and `digest_for()` preserve duplicate digests, and task keys include opaque relative-path hashes. Duplicate-file cache invalidation test passes. |
| I-03 | **FIXED** | CLI now passes AI request/dry-run overrides to `run_scan()`, and optional reviewer loading is preserved. `--ai-dry-run --offline` reports `requested=true`, `dry_run=true`, and an explicit status. |
| I-04 | **FIXED** | `_exit_code_for()` unwraps `VerifyFinding`, skips `FIXED`, and evaluates the embedded finding severity. Verify threshold regression test passes. |
| I-05 | **FIXED** | Path-bearing parsers use `require_relative_path()` and fail closed; `run_tool()` validates findings against `allowed_paths`. Outside-root and `file=None` tests pass. |
| I-06 | **FIXED** | `redact_finding()` recomputes fingerprint and ID when identity-bearing fields are redacted. Raw-secret and masked-equivalent fingerprint tests pass. |
| M-01 | **FIXED** | Ruff now reports only the six pre-existing 2A/2E findings; no Wave 1-owned lint findings remain. |

### Round 2 verdicts

- **New findings:** None.
- **Stage 1 spec compliance:** **PASS**
- **Stage 2 code quality / security:** **PASS**
- **Round 1 findings open:** 0 / 15

## MERGE BLOCKED: no
