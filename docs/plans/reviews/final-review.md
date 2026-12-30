# VibeCheck v2.0 — Independent Final Two-Stage Review

- **Repository:** `/root/vibecheck`
- **Branch / HEAD:** `v2` / `7d64927` (`merge: wave 3B red-team hardening`)
- **Review date:** 2026-12-27 UTC
- **Scope:** `v2-master-directive.md` Pillars A–G and all invariants, `v2-architecture.md` frozen interfaces and threat model, all 44 tasks in `v2-implementation-plan.md`, and all prior wave reviews.
- **Review mode:** read-only; only this report was added.
- **Model/skills:** Agentastic Code Free, using the local `code-review` workflow.

## Verification command summary

| Command / check | Result |
|---|---|
| `python3 -m pytest tests -v` | **FAIL** — 692 collected; **689 passed, 2 failed, 1 skipped** in 87.77s. Failures: `tests/e2e/test_dogfood.py::test_repository_dogfood_scan_is_clean` and `tests/redteam/test_benchmarks.py::test_vibecheck_repository_self_scan_has_zero_fix_now_findings`. The skip is the opt-in Docker smoke test. |
| `PYTHONPATH=src python3 -m vibecheck doctor` | **PASS** — exit 0; 8 installed / 0 missing: Bandit, ESLint, Gitleaks, npm, npm-audit, pip-audit, Ruff, Semgrep. |
| `PYTHONPATH=src python3 -m vibecheck doctor --json` | **PASS** — exit 0; schema version 2.0; all 8 scanner entries, OS install hints, fallback rules, and configured limits present. |
| Five sample scans with `--offline --json --sarif --prompt-bundle --out` | **PASS** — all exit 0; all JSON reports validate against the Draft 2020-12 schema; all SARIF files validate against the published SARIF 2.1.0 schema; zero raw provider/PEM secrets found in any surface. Per sample: `insecure_app` 5 findings / 1 fix-now; `insecure_js` 9 / 3; `leaky_app` 12 / 7; `messy_app` 19 / 4; `vulnerable_js` 0 / 0. All are honestly marked incomplete because network runners are skipped offline. |
| Live before/after verify demo | **PASS** — exit 1; 2 `FIXED`, 1 `STILL_OPEN`, 0 `NEW`, 2 `CHEATED`; scorecard reports 1 moved secret; no secret appears in JSON or HTML. |
| MCP stdio smoke | **PASS** — initialize negotiated protocol `2025-06-18`; `tools/list` returned all 5 required tools; positive `vibecheck_scan`, `vibecheck_verify`, `vibecheck_explain_rule`, `vibecheck_check_packages`, and `vibecheck_deploy_readiness` calls all returned `isError: false`; stdout was protocol-only and stderr was empty. |
| Dogfood self-scan | **FAIL for DoD** — scan exited 0 and leaked no secrets, but produced **18 fix-now findings**, all under ignored developer worktrees (`.worktrees/`), so the two zero-fix-now dogfood assertions fail. |
| Placeholder scan in `src` | **PASS** — no TODO/FIXME/NotImplementedError placeholder stubs; `pass` occurrences are cleanup/control-flow handlers, not unfinished implementations. The test `test_production_code_has_no_stub_markers` passed. |
| Exit-code checks | **PASS** — scan `--fail-on fix_now` on `samples/leaky_app` returned 1; removed `--no-ai` returned 2; anti-cheat with `--fail-on none` returned 1. |
| `ruff check src tests` | **FAIL** — exit 2 because Ruff attempts to parse the intentionally malformed `tests/fixtures/redteam/hostile-manifests/pyproject.toml`. `ruff check src tests --exclude tests/fixtures` passed. |
| `git diff --check` / `git status --porcelain` | **PASS** — clean before writing this report; no target/report/cache artifacts in the tracked tree. |
| `VIBECHECK_DOCKER_SMOKE=1` packaging smoke | **PASS** — image builds, runs as non-root, passes both virtualenv `pip check`s, and all scanners execute. |
| `python3 -m compileall -q src` | **PASS** — exit 0. |

The checkout is not editable-installed in the host interpreter, so direct live CLI checks used `PYTHONPATH=src`; wheel installation was independently exercised by the packaging tests and Docker smoke.

---

## Stage 1 — Spec Compliance

**Verdict: FAIL**

| Area | Verdict | Evidence and assessment |
|---|---|---|
| **Pillar A — Core engine, schema, config, parallelism, cache** | **FAIL** | Canonical frozen models, deterministic fp1 identities, `.vibecheckignore`, config precedence/allow-listing, hard safety ceilings, universal redaction, bounded no-follow reads, OS-user cache, private permissions, and deterministic parallel merge are implemented and tested. However, graceful cancellation is incomplete: SIGINT does not terminate the scan or child scanner, and can leave an orphan process while the CLI remains alive. |
| **Pillar B — Hardened original 9 checks + 6 new families** | **PASS** | All original subjects remain represented, and all six new families exist with canonical rule IDs: client-secret exposure, BaaS/RLS, unprotected routes, auth/session traps, deployment/injection risks, and slopsquatting. `rules list --json` returned 41 rules (34 built-in and 7 external). The focused check matrix passed **90 tests**. Manifest support covers all nine required formats, and offline typosquatting runs in real scans. |
| **Pillar C — Anti-cheat verify engine** | **PASS** | `verify --against` and `--git-base` classify `FIXED`, `STILL_OPEN`, `NEW`, and `CHEATED`; all four detectors (suppression, swallowed exception, test sabotage, moved secret) exist; terminal/JSON/HTML/MCP scorecards agree. The live demo produced both `FIXED` and `CHEATED`; the non-overwriting Git test passed. |
| **Pillar D — MCP, prompt bundle, SARIF, exit codes, CI** | **PASS** | Five strict MCP tools and stdio JSON-RPC smoke passed; prompt bundles are dependency-ordered, fenced, redacted, and anti-injection; SARIF 2.1.0 validates against the published schema; exit codes 0/1/2 and anti-cheat override were verified; composite `action.yml` and example workflow are valid and write outside the target. |
| **Pillar E — Optional AI review** | **PASS** | Strict opt-in, OpenAI-compatible env settings, stdlib client, redirect refusal, response cap, response schema validation, redaction before prompt construction, `--ai-dry-run` with zero network calls, and `--ai-max-files` are implemented. Live dry-run printed the redacted file list and token estimate; mocked CLI/AI tests passed without external network. |
| **Pillar F — Interactive single-file HTML** | **PASS** | Self-contained file with CSP, no CDN/external assets, escaped server-side output, `textContent` DOM updates, readiness banner, severity/confidence/category/search controls, priority vs grouped view, copy-all/per-card copy, verify scorecard, and dark/light theme. Hostile filename/snippet tests passed. |
| **Pillar G — Packaging, doctor, Docker, docs** | **PASS** | `pyproject.toml` supports Python 3.11+, Click 8.1.8/Rich 13.9.4 only, includes package data and extra groups. Doctor human/JSON modes passed. Multi-stage Docker image built and passed the full scanner smoke test. README, MCP/CI docs, architecture docs, and CHANGELOG cover the required material. |
| **Definition of Done** | **FAIL** | The mandatory full test command does not pass in the supplied release workspace (2 failures), and the dogfood scan is not clean while `.worktrees/` exists. |
| **Invariant 1 — read-only** | **PASS** | Snapshot and Git paths are no-follow/read-only; verify leaves the Git index unchanged; cache and output paths are confined outside the target unless explicitly requested. |
| **Invariant 2 — zero secret leakage** | **PASS** | Redaction is applied at adapter, engine, cache, model, renderer, exporter, MCP, and AI boundaries. Sample/export scans, verify demo, and hostile XSS/redaction tests found no raw provider/PEM values in any output. |
| **Invariant 3 — radical honesty** | **FAIL** | Package-registry coverage is discarded when `NonexistentPackagesCheck` returns only its findings. Offline scans report the built-in check as `ran` and a one-check scan as `incomplete=false`, `READY TO SHIP`, even though package existence/age checks were not performed; online all-unknown lookup failures also report `ran` with an empty reason. |
| **Invariant 4 — plain English** | **PASS** | Rule metadata and finding schemas require title, explanation, consequence, and remediation; rule explain/list output provides concise plain-English descriptions. |
| **Invariant 5 — offline deterministic default** | **PASS** | `--offline` prevents network runners and registry requests while preserving bundled typosquat checks; deterministic ordering and fingerprints are covered by tests. The honesty defect above is a status-propagation issue, not an outbound-request issue. |

---

## Stage 2 — Code Quality, Security, and Maintainability

**Verdict: FAIL**

The core security boundaries are strong: bounded file/Git/subprocess reads, sanitized subprocess environments, no shell execution, no target imports, recursive redaction, escaped HTML/terminal/Markdown/prompt output, strict MCP framing, and provider redirect rejection. The findings below are concrete, reviewable defects that block release.

### Critical

None.

### Important

#### I-01 — SIGINT does not cancel the running scan and can orphan the scanner child

- **Location:** `src/vibecheck/engine.py:271-319`, `src/vibecheck/cli.py:400-409`, `src/vibecheck/runners/base.py:258-347`
- **Problem:** `KeyboardInterrupt` is not caught at the CLI/engine boundary. `_run_tasks()` sets `cancel_event` only after its own timeout wait and never exposes that event to `RunnerContext` or `run_tool()`. On SIGINT, Click prints `Aborted!`, but the non-daemon worker thread keeps waiting for the child, so the process does not exit promptly or with code 2.
- **Evidence:** A subprocess scan was started with a fake `bandit` process that slept 5 seconds; SIGINT was sent after 0.8 seconds. After a 2-second wait, the CLI was still alive (`EXITED_PROMPTLY=False`); the child was then force-killed. An earlier 30-second run left the fake scanner and `sleep` orphaned under PID 1. No partial output was written, but the specified cancellation behavior and exit code were not met.
- **Suggested fix:** Install an explicit SIGINT/KeyboardInterrupt handler that sets the shared cancel event, propagates it into `RunnerContext`/`run_tool()`, terminates each child process group, joins readers/workers, and exits 2. Add a subprocess regression test asserting timely exit and no surviving child.

#### I-02 — Package-registry skipped/failed lookups are hidden from scan completeness

- **Location:** `src/vibecheck/checks/package_intel.py:316-336`, `src/vibecheck/checks/nonexistent_packages.py:99-112`, `src/vibecheck/engine.py:144-199`
- **Problem:** `PackageIntel.run()` returns a real `package-registry` status for offline or online registry lookup, but `NonexistentPackagesCheck` converts the `PackageCheckReport` to findings only. The engine therefore labels the built-in check `ran` and discards the registry status. Even when every online lookup returns `unknown`, the direct package report still claims `ran` with an empty reason.
- **Evidence:** With one requirement and only `NonexistentPackagesCheck` enabled, an offline `run_scan()` returned `scanner_statuses == [('nonexistent-packages', 'ran', '')]`, `summary.incomplete == false`, and `READY TO SHIP`. A direct `PackageIntel.run(..., offline=False)` with a lookup returning `LookupResult(None, None, 'unknown')` returned `status=ran`, `reason=''`, while the record itself had `lookup_status=unknown`. This violates the radical-honesty invariant.
- **Suggested fix:** Preserve and propagate `PackageIntel`'s status into the engine (e.g., extend check outcomes/`CheckResult`, or emit an explicit `package-registry` status). Mark offline lookups skipped and all/partial unknown lookups failed/incomplete with a redacted reason; add engine-level assertions for incomplete/readiness.

#### I-03 — Release self-scan and the mandatory full test run fail in the supplied workspace

- **Location:** `.vibecheckignore:1-5`, `tests/e2e/test_dogfood.py:94-95`, `tests/redteam/test_benchmarks.py:48-50`
- **Problem:** The repository contains nine ignored developer worktrees under `.worktrees/`. The scanner correctly does not consume `.gitignore`, and `.vibecheckignore` excludes only root `tests/`, `samples/`, and `docs/plans/`. It therefore scans fixture copies inside `.worktrees/` and reports `fix_now` findings.
- **Evidence:** The full suite produced **10** self-scan `fix_now` findings in the two dogfood assertions; a direct scan of the same tree produced **18** `fix_now` findings, all under `.worktrees/`, with zero findings outside it. This makes the Definition-of-Done command fail despite a clean `git status`.
- **Suggested fix:** Remove the linked worktrees before release acceptance and/or add `.worktrees/` to `.vibecheckignore` as repository-local generated state. Re-run both dogfood tests from the release workspace.

### Minor

#### M-01 — Required Ruff gate fails on an intentionally malformed test fixture

- **Location:** `tests/fixtures/redteam/hostile-manifests/pyproject.toml:1`
- **Evidence:** `ruff check src tests` exits 2 while attempting to parse this deliberately invalid TOML fixture (`[project` without a closing bracket). `ruff check src tests --exclude tests/fixtures` reports `All checks passed!`, so production/test code itself is lint-clean.
- **Suggested fix:** Exclude `tests/fixtures/**` in the Ruff invocation/configuration or store the malformed input with a non-config suffix so the Task 44 gate can complete.

#### M-02 — Latent fallback references a nonexistent enum member

- **Location:** `src/vibecheck/verify.py:224-228`
- **Evidence:** `_synthetic_finding()` uses `FindingCategory.SECURITY`, but `FindingCategory` defines only `SECRETS`, `AUTH`, `SUPPLY_CHAIN`, `BAAS`, and `QUALITY`. Current anti-cheat rule metadata is always present, so the branch is unreachable in normal execution, but any missing metadata would raise `AttributeError` instead of producing a fallback finding.
- **Suggested fix:** Use `FindingCategory.SECRETS` for moved secrets and `FindingCategory.QUALITY` otherwise (or intentionally add the enum member and schema value), and add a missing-metadata unit test.

### Finding summary

- **Critical:** 0
- **Important:** 3
- **Minor:** 2
- **Total:** 5

## Stage 2 security conclusions

- **No critical remote-code-execution, target-write, or secret-disclosure defect was found** in the reviewed implementation. Target code is parsed as data only; subprocesses use argv with `shell=False`; Git filters/diff drivers are neutralized; symlinks and special files are skipped; output renderers escape hostile content; MCP framing is bounded; AI prompts are redacted/fenced and redirects are rejected.
- The release blocker is operational correctness and honesty: cancellation hangs, package-registry coverage is misreported, and the requested release test gate fails.

## Final verdict

- **Stage 1 — Spec Compliance:** **FAIL**
- **Stage 2 — Code Quality / Security / Maintainability:** **FAIL**
- **Open findings:** 3 Important, 2 Minor, 0 Critical

## Round 2 re-review — release sign-off

- **Fix range:** `7d64927..ce8c858`
- **Fix commits reviewed:** `a334232`, `a3a60e7`, `3f7ada6`, `56f75f3`, `ce8c858`
- **Scope:** all five Round 1 findings and the resulting focused changes. No product code was modified during this re-review.

### Round 2 verification commands

| Command | Result |
|---|---|
| `python3 -m pytest tests -q` | **PASS** — 696 passed, 1 skipped in 42.93s (the skip is the opt-in Docker smoke test). |
| `ruff check src tests` | **PASS** — exit 0, `All checks passed!`. |
| `python3 -m pytest tests/e2e/test_dogfood.py tests/redteam/test_benchmarks.py -q` | **PASS** — 6 passed in 10.40s. |
| Focused SIGINT, package-status, and fallback-category tests | **PASS** — 4 passed in 0.37s. |
| Manual offline package status probe | **PASS** — `nonexistent-packages` is `ran`; `package-registry` is `skipped` with an offline reason; `summary.incomplete` and readiness are both incomplete. |
| Synthetic fallback-category probe | **PASS** — moved-secret fallback reports category `secrets`. |

### Per-finding status

| Round 1 finding | Status | Verification |
|---|---|---|
| **I-01** — SIGINT cancellation and orphan child | **FIXED** | `src/vibecheck/cli.py:406-411` maps `KeyboardInterrupt` to exit 2; `src/vibecheck/engine.py:303-319` sets cancellation and gives workers a bounded grace period; every external adapter forwards `context.cancel_event` into `run_tool()`. The live process-group test sends SIGINT to a sleeping scanner, asserts exit 2 in under 5 seconds, no output write, and death of both scanner and sleeper PIDs. |
| **I-02** — package-registry status/completeness | **FIXED** | `NonexistentPackagesCheck._run_context()` now returns `CheckResult`; `engine._check_task()` preserves its extra status, disables caching unless every extra status is `RAN`, and appends/sorts it in `scanner_statuses` (`src/vibecheck/engine.py:163-219`, `521-556`). `PackageIntel` now marks unknown online lookups `FAILED`. The engine-level offline and unknown-lookup tests pass. |
| **I-03** — self-scan/release test gate blocked by worktrees | **FIXED** | `.vibecheckignore:7-8` excludes `.worktrees/`; both dogfood test modules now pass, and the complete suite passes. |
| **M-01** — Ruff gate parsing hostile fixture | **FIXED** | `pyproject.toml:59` excludes `tests/fixtures`; `ruff check src tests` passes cleanly. |
| **M-02** — invalid fallback category | **FIXED** | `src/vibecheck/verify.py:225` now uses `FindingCategory.SECRETS`; the missing-metadata regression test verifies both moved-secret and non-secret fallback categories. |

### New findings

#### M-03 (Minor) — Compatibility `run_checks()` helper still drops `CheckResult.status`

- **Location:** `src/vibecheck/checks/__init__.py:162-209`
- **Evidence:** `run_checks(..., offline=True)` recognizes a returned `CheckResult` and extracts its findings, but appends only the check-level `ScannerStatus`. A direct probe on a project with `requirements.txt` returned only `nonexistent-packages: ran`; it omitted the `package-registry: skipped (offline)` status that the production `run_scan()` path now correctly preserves.
- **Impact:** Non-blocking compatibility/test-helper inconsistency; the CLI, engine, MCP, HTML, JSON, and SARIF production paths all use the corrected status flow.
- **Suggested fix:** Append `raw_result.status` to `statuses` when `raw_result` is a `CheckResult`, then add an assertion to the existing offline `run_checks()` test.

### Round 2 verdicts

- **Stage 1 — Spec Compliance:** **PASS**
- **Stage 2 — Code Quality / Security / Maintainability:** **PASS** (one non-blocking Minor residual)
- **Round 1 findings resolved:** 5 / 5
- **New release-blocking findings:** 0
- **Remaining findings:** 1 Minor (`M-03`)

RELEASE READY: yes
