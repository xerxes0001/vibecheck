# VibeCheck v2.1 — Independent Final Two-Stage Review

- **Repository:** `/root/vibecheck`
- **Branch / HEAD:** `v2.1` / `9b495f93278ebe295ec70c8bfe2874fd982745b7`
- **Baseline:** `main` / `1bf1ad740a16cb5b7291915b893cc3102c172973`
- **Review package:** `/tmp/v21-final.diff` (33,139 lines; cross-checked against the repository)
- **Review date:** 2026-12-27 UTC
- **Scope:** `docs/plans/v2.1-master-directive.md` Pillars 1–4 and all invariants, `v2.1-architecture.md`, `v2.1-implementation-plan.md`, prior reviews, and the frozen diff.
- **Review mode:** read-only source review; only this report was added.
- **Skill:** local `code-review` workflow (frozen-scope detection, candidate cross-check, validation, and prioritized output).

## Verdicts

- **Stage 1 — Spec compliance: FAIL**
- **Stage 2 — Code quality / security / maintainability: FAIL**
- **Findings:** 0 Critical, 4 Important, 1 Minor
- **RELEASE READY: no**

---

## Stage 1 — Spec Compliance

| Area | Verdict | Assessment |
|---|---|---|
| **P1 — RepoGraph engine and shared extractors** | **FAIL** | Schema 2.1 models/serialization, shared extractor migration, confidence tiers, analytics, clustering, redaction, and deterministic IDs are present and tested. However, shared JS guard evidence misclassifies environment-variable identifiers as auth guards (I1), and lens findings applied after graph construction do not recompute reading order (I3). |
| **P2 — `vibecheck map`, HTML explorer, Mermaid** | **FAIL** | All required flags are present; JSON/Mermaid stdout is clean; HTML is self-contained with strict CSP, no CDN/external URLs, no raw machine paths, and valid inline JS; Mermaid sanitization and caps pass hostile tests. Map scorecards do not honor rule configuration (I2), and Start-Here reading order can ignore fix-now lens findings (I3). |
| **P3 — Production lenses** | **FAIL** | All 12 canonical rules are registered and selectable; scan defaults to no lens findings; scorecards have the required statuses and formulas. Guard extraction can suppress `inconsistent-route-auth` / unprotected-route results (I1), and disabled/overridden rules remain reflected in map scorecards (I2). |
| **P4 — MCP graph tools, docs, demo** | **FAIL** | Both required tools and exact schemas are present; normal responses are redacted, bounded, and schema 2.1; docs and demo are complete. The 32,000-character response budget is not a hard cap when fixed fields such as `metrics.warnings` are large (I4). |
| **Invariant — read-only target** | **PASS** | Graph/map/MCP code reads through `FileIndex`; no target writes were found; tests and live runs preserved the target. |
| **Invariant — universal redaction** | **PASS** | Graph canonicalization, HTML JSON escaping, Mermaid sanitization, MCP payload redaction, and demo generation remove provider-shaped secrets and machine paths. Red-team tests pass. |
| **Invariant — radical honesty** | **FAIL** | Confidence values and unresolved counts are generally honest, but I1 records an env var read as a high-confidence auth guard and I4 can exceed the stated MCP budget. |
| **Invariant — offline deterministic core** | **PASS** | No network calls in the graph/map/lens core; two independent builds of the integration fixture were byte-identical after removing `generated_at`. |
| **Invariant — self-contained HTML / CSP** | **PASS** | Exact CSP is emitted; no external assets, inline event attributes, `innerHTML`, or CDN references were found; Playwright/red-team checks pass. |

### Pillar checklist details

- **P1 schema and models:** PASS — strict schema 2.1, round-trip, enum/order constants, caps, serialization, and graph validation match the frozen contract.
- **P1 extractors:** PASS for reuse and deduplication; no duplicated `parse_python`, JS lexer, route, env, SQL, or manifest parser was found in `checks/`. Guard semantics have the I1 defect.
- **P1 analytics/clusters/overlay:** PASS for cycles, degrees, clusters, metrics, flows, and finding overlay; FAIL for post-lens reading-order recomputation (I3).
- **P2 CLI flags:** PASS — exact contract flags and defaults are exposed.
- **P2 map HTML:** PASS — interactive swimlanes, cluster drill-down, filters, inspector, reading order, scorecards, risk styling, responsive layout, accessible controls, and embedded JSON are present.
- **P2 Mermaid:** PASS — fixed layer subgraphs, sequential IDs, sanitization, risk classes, caps, and omission comments are present.
- **P3 rules:** PASS — 12 rule metadata entries are registered and visible through `rules list`.
- **P3 selection/defaults:** PASS — repeatable/comma-separated selection, map default `all`, scan default none, and invalid-value exit behavior are correct.
- **P4 tools/docs/demo:** PASS for surface completeness and redaction; FAIL for the MCP hard-budget edge case (I4).

---

## Stage 2 — Code Quality, Security, and Maintainability

### Important

#### I1 — Environment-variable identifiers are treated as auth guards, causing security false negatives

- **Confidence:** 99
- **Locations:** `src/vibecheck/graph/extractors/auth.py:45-46`, `src/vibecheck/graph/extractors/auth.py:159-192`
- **Category:** Security / false negative / shared-extractor regression
- **Evidence:** `api_key` and `apikey` are in the generic `_AUTH_WORDS` substring list. `js_guards()` scans every identifier token in the route context, and any match becomes a `GuardEvidence` unless it is a declaration. A token such as `process.env.OPENAI_API_KEY` is therefore recorded as an auth guard.
- **Concrete reproduction:** A minimal Express fixture with:
  - `const client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });`
  - a `POST /api/chat` handler that also reads `process.env.OPENAI_API_KEY` and calls `client.chat.completions.create(...)`
  produces `RouteDef(..., guards=('OPENAI_API_KEY',))` and zero findings from `UnprotectedRoutesCheck`. The route is unguarded and calls a paid provider, so baseline should emit `vibecheck.auth.unprotected-ai-route` (`fix_now`). The same false guard flows into graph `guarded_by_auth` edges and the boundaries lens.
- **Fix direction:** do not recognize arbitrary member/env identifiers as guards. Remove the loose `api_key`/`apikey` substring aliases and require JS guard tokens to appear in actual middleware/decorator/call/parameter guard positions (ignore `process.env.*`, `import.meta.env.*`, object keys, and plain property reads). Add a regression test for an Express route using `process.env.OPENAI_API_KEY` that must still emit the paid-route finding.

#### I2 — Map scorecards ignore disabled or severity-overridden lens rules

- **Confidence:** 98
- **Locations:** `src/vibecheck/graph/service.py:69-80`
- **Category:** User-facing correctness / configuration contract
- **Evidence:** `run_lenses()` computes findings and scorecards before `_apply_rule_config()` removes disabled rules or changes severities. The adjusted findings are overlayed, but `lens_run.scorecards` is attached unchanged.
- **Concrete reproduction:** With a config containing:
  ```toml
  schema_version = 1
  [rules."vibecheck.lens.ops.missing-lockfile"]
  enabled = false
  ```
  `build_map_bundle(..., lens_selection=('ops',))` returns zero findings (`bundle.findings == []`) while `graph.lens_scorecards` still contains `ops/warn/finding_count=1/fix_soon=1/score=90`. Severity and confidence overrides similarly leave the scorecard stale.
- **Fix direction:** apply rule configuration to lens findings first, drop disabled rules, then derive `LensResult.scorecard` with `scorecard_for()` from the surviving adjusted findings. Preserve the selected-lens ordering. Add regression tests for disabled rules and severity overrides on `map --lens`.

#### I3 — Lens findings do not refresh reading-order analytics

- **Confidence:** 97
- **Locations:** `src/vibecheck/graph/service.py:79-80`, `src/vibecheck/lenses/registry.py:269-272`
- **Category:** Analytics correctness / stale derived data
- **Evidence:** `build_graph()` computes reading order from the scan findings that were present at construction time. `build_map_bundle()` and `apply_lenses()` then apply lens findings with `apply_findings()` but never recompute `compute_analytics()`. The node risk overlay updates, but the Start-Here score, rank, and reasons remain stale.
- **Concrete reproduction:** A React component that imports `@supabase/supabase-js` gets the boundaries lens finding `client-direct-db-import` (`fix_now`). After `build_map_bundle(..., lens_selection=('boundaries',))`, the component node has `max_severity=fix_now` and `finding_counts={'fix_now': 1, ...}`, while the corresponding `ReadingStep` still has score `15` and only `reason=('ui component',)`; the `fix_now finding` +40 score and reason are absent.
- **Fix direction:** recompute analytics after the final finding overlay in `build_map_bundle()` and in `apply_lenses()` (or explicitly recompute reading order and flows). Use the existing `compute_analytics()` pipeline so the derived graph remains internally consistent, then add a test asserting that a lens `fix_now` finding raises `ReadingStep.score` and adds its reason.

#### I4 — MCP map response can exceed the 32,000-character budget

- **Confidence:** 99
- **Locations:** `src/vibecheck/mcp_tools.py:859-894`, `src/vibecheck/mcp_tools.py:953`
- **Category:** MCP contract / token budget
- **Evidence:** `_trim_map_payload()` drops findings, flows, edges, clusters, then trailing nodes, but never trims or replaces `metrics` (including unbounded `warnings` and `cycles`), `reading_order`, or `lens_scorecards`. Once every listed collection is empty, it returns even if serialized size is still above `_MAP_RESPONSE_BUDGET`.
- **Concrete reproduction:** Passing a valid map-shaped payload with 20 nodes and 600 `metrics.warnings` entries yields `63,069` characters before trimming and `61,392` characters after `_trim_map_payload()`, with all nodes removed and `truncated=True`, still well over the required `32,000` cap. `FileIndex` can generate many warnings (e.g., skipped files), so this is reachable through the public tool.
- **Fix direction:** enforce the budget as a loop invariant. Trim or summarize `metrics.warnings`/`metrics.cycles` and cap or drop remaining `reading_order`/`lens_scorecards` as needed; assert `_serialized_size(result) <= budget` as the final contract. Add a boundary test with large warnings/metrics.

### Minor

#### M1 — New CLI exception wrappers add `# noqa: BLE001` suppressions

- **Confidence:** 100
- **Locations:** `src/vibecheck/cli.py:375`, `src/vibecheck/cli.py:388`, `src/vibecheck/cli.py:412`
- **Evidence:** The diff adds three `except Exception` handlers with `# noqa: BLE001 - ...` in the new map service/renderer helpers. No `eslint-disable` directives were added. The broad catches are intentional CLI-to-exit-2 boundaries, but they do add lint suppressions contrary to the requested hygiene check.
- **Fix direction:** catch the expected exception types where feasible, or centralize the boundary conversion in one already-reviewed helper so the new surface does not add three standalone suppressions. If broad exception handling is intentional, document one reviewed policy instead of relying on fresh `noqa` comments.

### Cross-check notes

- The earlier Wave 1 findings already marked fixed in `docs/plans/reviews/v21-wave1-review.md` remain fixed in the reviewed HEAD: graph redaction, malformed Python parsing, paid-route helper attribution, guard-name support, provider evidence, Supabase chaining, dynamic-route non-fabrication, ambiguous Python resolution, and finding-overlay ordering.
- The `# noqa` finding is a process/hygiene issue, not a security defect; the three Important findings above are concrete, reproducible behavior defects.
- No critical RCE, target-write, secret-disclosure, XSS, or Mermaid-injection defect was found.

---

## Live Command Results

### Required verification battery

| Command / check | Result |
|---|---|
| `python3 -m pytest tests -q` | **PASS** — `1064 passed, 1 skipped in 130.15s`; the skip is the opt-in Docker build/smoke test. |
| `python3 -m pytest tests -v \| tail -3` | **PASS** — `1064 passed, 1 skipped in 129.52s`. |
| `ruff check src tests` | **PASS** — `All checks passed!` |
| `PYTHONPATH=src python3 -m vibecheck map samples/clean_react_vite_ts --offline --lens all --json -` | **PASS** — exit 0; 13 nodes, 6 edges, 0 flows, 6 reading-order steps, 0 orphan modules, 10,223-byte JSON; scorecards: architecture pass 100, boundaries pass 100, ops warn 90, reliability warn 90; `incomplete=false`. |
| `PYTHONPATH=src python3 -m vibecheck scan samples/clean_react_vite_ts --offline --json -` | **PASS** — exit 0; 0 findings (0 fix-now, 0 fix-soon, 0 minor). |
| `PYTHONPATH=src python3 -m vibecheck scan . --offline --json /tmp/v21-self-scan.json` | **PASS for dogfood gate** — exit 0; 10 minor findings, **0 fix-now, 0 fix-soon**; scan is incomplete because offline skips external scanners. |
| `PYTHONPATH=src python3 -m vibecheck map . --offline --lens all --json /tmp/vc-self-map.json` | **PASS** — exit 0 in 11.95s / 182 MB RSS; 113 nodes, 394 edges, 0 flows, 8 reading-order steps, 5 clusters, 0 orphans, 0 cycles; architecture score 70 (`needs_work`, 10 findings), boundaries 100, ops 87, reliability 100. |
| Demo artifact check | **PASS** — 71,701 bytes / 1,195 lines; no machine paths, no external URLs, exact CSP present, embedded JSON parses with schema `2.1`, no inline `on*` handlers, and extracted inline JS passes `node --check`. |
| MCP smoke | **PASS** — `vibecheck_map` returned schema 2.1, 17 nodes, `max_nodes=20`, 17,275 content bytes, no truncation; `vibecheck_trace_flow` returned schema 2.1, `target.file=app.py`, 7 downstream neighbors, 4,916 content bytes; provider-secret redaction check passed. |
| PrepTracker map | **PASS** — CLI exit 0 in **7.30s** / 357 MB RSS; 478 nodes, 12 clusters (12 clustered HTML nodes, auto detail clustered), 402 Mermaid lines / 122 Mermaid nodes / 19,498 bytes; `incomplete=true` with 2 warnings (`skipped a file over the size limit`, `skipped a binary file`). |
| Anti-bloat counts | **PASS for parser reuse; size increased** — 93 tracked `src/**/*.py` files / 32,842 LoC versus 63 files / 22,550 measured LoC on `main` (directive states 22,415 baseline): +30 files, +10,292 LoC. No duplicated parser implementations were found under `checks/`; checks consume `graph.extractors`. |
| Determinism | **PASS** — two builds of `tests/fixtures/integration_v21/multi_surface_app` were byte-identical after removing `generated_at` (`sha256 038b71b47ba81075a8e1704aa6ce24c9934a09e0e32b4fb77c59c8727e4e42b2`). |
| `git status --porcelain` | **PASS before adding this report** — no tracked, staged, untracked, or deleted changes. |
| Diff hygiene | **FAIL (Minor M1)** — three new `# noqa: BLE001` lines in `src/vibecheck/cli.py`; no `eslint-disable` lines. `git diff --check` also reports trailing whitespace in added planning/review docs and blank lines at EOF in three tests, neither of which is runtime-impacting. |

### Additional contract checks

- `PYTHONPATH=src python3 -m vibecheck map --help` shows all required flags: `--out`, `--html`, `--open`, `--json`, `--mermaid`, `--detail`, `--lens`, `--offline`, `--config`, `--no-cache`.
- `PYTHONPATH=src python3 -m vibecheck rules list --json` reports exactly 12 canonical `vibecheck.lens.*` rules.
- `PYTHONPATH=src python3 -m vibecheck scan samples/clean_react_vite_ts --offline --lens all --json -` emits only selected lens findings (2 fix-soon), confirming opt-in behavior.
- The demo artifact contains no raw `AKIA`-shaped token, no `/root`, `/home`, `/tmp`, or `C:\` path, and no remote `src`/`href` reference.
- `python3 -m vibecheck map` and the MCP map tool use the same `build_map_bundle` path, so I2/I3 affect HTML, JSON scorecards, and MCP scorecards consistently.

---

## Final Decision

- **Stage 1 — Spec compliance:** **FAIL**
- **Stage 2 — Code quality / security / maintainability:** **FAIL**
- **Open findings:** 4 Important, 1 Minor; 0 Critical
- **Blocking issues:** I1, I2, I3, I4
- **Do not merge to `main`.**

RELEASE READY: no

---

## Round 2 re-review

**Review scope:** `9b495f9..9cc7e0b` on branch `v2.1` (fixes `1704644`, `0a89d6e`, `9cc7e0b`, `5a05ea5`, `92c9cc4`, `b9c6471`; 14 source/test files, +635/-131)
**Date:** 2026-12-27 UTC

### Verdicts

- **Stage 1 — Spec compliance: PASS**
- **Stage 2 — Code quality / security / maintainability: PASS**
- **Prior findings:** I1, I2, I3, I4 and M1 **FIXED**; 0 open
- **New findings:** 1 Minor, non-blocking (N1)
- **RELEASE READY: yes**

### Per-finding status

| Finding | Status | Verification |
|---|---|---|
| I1 — Env identifiers treated as auth guards | **FIXED** | `_AUTH_WORDS` no longer contains `api_key`/`apikey`, and `js_guards()` now accepts only call-chain, middleware/decorator argument, or parameter guard positions. The Express fixture with `process.env.OPENAI_API_KEY` plus an OpenAI call returns `guards=()` and emits `vibecheck.auth.unprotected-ai-route` at `fix_now`. Regression tests cover env vars, data objects, middleware args, route args, and decorators. |
| I2 — Map scorecards ignored rule configuration | **FIXED** | `run_lenses(..., config=...)` applies `apply_rule_config()` before building each scorecard; `build_map_bundle()` and `run_scan()` pass the effective config. A disabled `missing-lockfile` rule now yields no findings and an `ops/pass/100/finding_count=0` scorecard. Severity-override tests assert `fix_now` count, score 75, and `needs_work`. |
| I3 — Lens findings did not refresh reading order | **FIXED** | `build_map_bundle()` and `apply_lenses()` now call `compute_analytics()` after `apply_findings()`. The client-direct-db-import reproduction now yields reading score 55 and reasons `('fix_now finding', 'ui component')`, with regression coverage. |
| I4 — MCP map exceeded the 32,000-character budget | **FIXED** | `_trim_map_payload()` now caps metrics lists, reading order, scorecards, nodes, and remaining string fields. A payload with 600 large warnings shrinks from `61,842` to `1,661` characters, below `32,000`; the end-to-end MCP test also asserts the serialized result is within budget. |
| M1 — New standalone `# noqa` suppressions | **FIXED** | CLI exception handling is centralized in `_cli_boundary()`. The fix removes six pre-existing scattered suppressions and adds one reviewed boundary suppression in `src/vibecheck/cli.py:83`; no `eslint-disable` directives were added. |

### New findings

#### N1 — Narrowed JS guard matcher drops Express middleware arrays and API-key middleware names

- **Severity:** Minor (non-blocking)
- **Confidence:** 94
- **Locations:** `src/vibecheck/graph/extractors/auth.py:15-45`, `src/vibecheck/graph/extractors/auth.py:222-253`
- **Evidence:** The I1 fix removed `api_key`/`apikey` names entirely, and `_js_guard_argument()` explicitly rejects guard identifiers inside `[...]`. Express supports middleware arrays (`app.post(..., [authMiddleware], handler)`), and API-key guard functions (for example `requireApiKey` or `apiKeyAuth`) are common. Both are now reported as unguarded.
- **Concrete reproduction:** A `POST /api/items` Express route registered with `requireApiKey` or `[authMiddleware]` yields `guards=()` and `vibecheck.auth.unprotected-mutating-route`. These are extra findings (false positives), not missed security findings.
- **Fix direction:** Restore API-key guard vocabulary only for explicit guard positions, and allow an identifier in a bracketed middleware array when that array is an argument of a recognized route/use call. Add negative tests for both forms.

### Round 2 live verification

| Command / check | Result |
|---|---|
| `python3 -m pytest tests -q` | **PASS** — `1072 passed, 1 skipped in 158.27s`; skip is the opt-in Docker smoke test. |
| `ruff check src tests` | **PASS** — `All checks passed!` |
| I1 targeted Express + `OPENAI_API_KEY` + paid call | **PASS** — extracted route has no guards; `unprotected-ai-route` emitted as `fix_now`. |
| I4 large-warning map payload | **PASS** — `61,842` → `1,661` characters (`≤ 32,000`). |
| I2 disabled lens-rule map bundle | **PASS** — zero findings; ops scorecard `pass`, `finding_count=0`, score `100`. |
| I3 lens `fix_now` reading-order overlay | **PASS** — reading score increased by 40 and includes `fix_now finding`. |

## Round 2 Final Decision

- **Stage 1 — Spec compliance:** **PASS**
- **Stage 2 — Code quality / security / maintainability:** **PASS** (one non-blocking Minor residual)
- **Blocking findings:** none
- **Prior findings resolved:** 5 / 5
- **New findings:** 1 Minor (N1)
- **Do not merge automatically to `main`.**

RELEASE READY: yes
