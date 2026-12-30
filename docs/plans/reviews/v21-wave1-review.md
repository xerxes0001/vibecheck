# VibeCheck v2.1 — Wave 1 Independent Review

**Review scope:** `910e5cc..f9b5c73` on branch `v2.1` (47 files, +10,204/-2,470)
**Review package:** `/tmp/v21-wave1.diff` (13,940 lines)
**Date:** 2026-12-27

## Verdicts

- **Stage 1 — Spec compliance: FAIL**
- **Stage 2 — Quality/security/maintainability: FAIL**
- **Findings:** 1 Critical, 8 Important, 1 Minor
- **WAVE 1 MERGE READY: no**

## Stage 1 — Spec Compliance (Tasks 1–12)

| Task | Verdict | Verification |
|---|---|---|
| 1. RepoGraph models and schema 2.1 | **PASS** | All frozen enums and dataclass fields/defaults match; strict serializer rejects unknown/missing fields and invalid types; round-trip and declaration-order tests pass; Draft 2020-12 schema is strict with all fields required. |
| 2. JS lexer move and re-exports | **PASS** | `Token`, `LexLine`, and `iter_tokens` preserve object identity; legacy imports remain valid; delimiter/property helpers are shared. |
| 3. Python parsing and import extraction | **FAIL** | Import extraction and `parse_python` re-export work, but ambiguous imports resolve to one candidate instead of returning `None` (Important I7). |
| 4. Manifest parsing move | **PASS** | Baseline parser behavior is preserved; `PackageSpec` identity and warning behavior are maintained; dependency edges are limited to explicit lockfile lists. |
| 5. JS/TS import extraction | **PASS** | Static, side-effect, CommonJS, and dynamic imports are extracted with deterministic sorting and indexed-only suffix resolution. |
| 6. Route and API-call extraction | **FAIL** | Dynamic paths are fabricated as high-confidence `/unknown` routes (Important I6), and provider association/lines changed for JS route handlers (Important I2). |
| 7. Env, auth-guard, and external-call extractors | **FAIL** | Required guard names (`session`, `jwt`, `permission_required`) are not recognized (Important I3), and substring matching fabricates high-confidence provider calls (Important I4). |
| 8. Database, BaaS, deploy, and CI extractors | **FAIL** | Generic `.from(...)` calls become Supabase queries (Important I5); Prisma `updateMany`/`deleteMany` lose operation semantics (Minor M1). |
| 9. RepoGraph builder | **FAIL** | Structural identifiers bypass redaction (Critical C1), and findings supplied to `build_graph()` never affect reading-order scores (Important I8). |
| 10. Analytics | **PASS** | Cycles, degrees, hotspots, orphans, flows, flow tracing, and reading-order algorithms are deterministic and match the isolated helper contracts. The missing recomputation after builder overlay is tracked under Task 9/I8. |
| 11. Clustering and findings overlay | **PASS** | Cluster rollups, singleton merging, caps, representatives, cross/internal edge counts, node finding propagation, flow risk updates, and scorecard attachment match the frozen interface. |
| 12. Public exports and suite compatibility | **PASS** | Required public graph exports are present and graph modules have no forbidden upward imports. All expected tests pass, though several check-adapter behavior regressions are not covered by the suite (I1, I2, I3). |

The 859-test v2.0.1 baseline remains covered by the passing suite: `917 passed, 1 skipped`, with 58 new Wave 1 tests. The adapter regressions below are reachable through existing check APIs but are not asserted by those tests.

## Stage 2 — Findings

### Critical

#### C1 — Raw secrets bypass universal redaction in graph identifiers and structural fields

**Confidence:** 99  
**Locations:** `src/vibecheck/graph/builder.py:392-430`, `src/vibecheck/graph/builder.py:510-523`

**Evidence:** Only display labels are passed through `_bounded()`/`redact_text()`. Raw route paths are used in `build_node_id(...)`, raw environment names populate node IDs and `env_reads`, and raw file/export identifiers are copied into graph fields. A provider-shaped credential in a route path therefore reappears unredacted in `node.id`, edge IDs, and serialized JSON even while `node.label` is masked.

**Reproduction:** Build a graph from a Python route whose path contains a synthetic AWS-shaped credential, then call `repo_graph_to_json(graph)`. The serialized output still contains the complete credential (`raw_secret_in_json == True`), while the route label is masked.

**Fix:** Define one redacted canonicalization path for every source-derived string copied into graph models (`id`, `file`, `exports`, `env_reads`, `path`, `risk_reason`, and reading-order symbols). Keep raw values only in private lookup maps for matching. Add a graph JSON/Mermaid/HTML/MCP leak test using a provider-shaped token in a route path and an export name.

### Important

#### I1 — Syntax-error Python files crash `HardcodedSecretsCheck`

**Confidence:** 99  
**Location:** `src/vibecheck/checks/hardcoded_secrets.py:194-198`

**Evidence:** The refactor replaces `ast.parse()` with `parse_python()`, which returns `None` for malformed Python. The old `try/except SyntaxError` is now dead code, and `_python_secret_entries(tree)` receives `None`, causing `ast.walk(None)` to raise `AttributeError`.

**Reproduction:** Run `HardcodedSecretsCheck().run(root)` on a directory containing one invalid `.py` file. Baseline returned no findings; the branch raises `AttributeError: 'NoneType' object has no attribute '_fields'`.

**Fix:** Replace the obsolete `try/except` with `tree = parse_python(source)` followed by `if tree is None: continue`. Add a malformed-Python regression test.

#### I2 — Paid-route association regressed for JS handlers and declaration order

**Confidence:** 98  
**Locations:** `src/vibecheck/checks/unprotected_routes.py:81-97`, `src/vibecheck/graph/extractors/api.py:437-465`, `src/vibecheck/graph/extractors/api.py:499-593`

**Evidence:** `_route_is_paid()` considers any provider call in the same file with `call.line <= route.end_line` to belong to the route. Express/Fastify `RouteDef.end_line` is only the route declaration line, so provider calls in a separately declared handler below are ignored. Conversely, an unrelated provider client constructed above a route marks later routes as paid. Next App also collapses per-method lines to the earliest method line.

**Reproduction:** `app.get('/ai', handler);` followed by a handler calling a provider produces no finding. Moving the identical provider call above the route produces an `unprotected-ai-route` finding. `const client = new OpenAI();` above an otherwise plain GET route also produces a false `unprotected-ai-route` finding.

**Fix:** Carry per-route handler/service evidence or the handler body span in `RouteDef`, associate calls by handler rather than a single upper line bound, and preserve per-method lines for Next App routes.

#### I3 — Required guard names are not recognized

**Confidence:** 96  
**Locations:** `src/vibecheck/graph/extractors/auth.py:15-73`

**Evidence:** The frozen interface explicitly includes `session`, `jwt`, and `permission_required`. `is_guard_name()` returns `False` for all three. A mutating route decorated with `@permission_required("admin")` is therefore reported as `unprotected-mutating-route`.

**Reproduction:** Extract guards from a route decorated with `@permission_required("admin")`; the route has `guards == ()`, and `UnprotectedRoutesCheck` emits an unguarded-route finding.

**Fix:** Add the exact frozen names to the guard vocabulary and test direct extraction plus suppression of route findings for each required name.

#### I4 — Provider detection fabricates high-confidence external calls

**Confidence:** 94  
**Locations:** `src/vibecheck/graph/extractors/services.py:45-52`, `src/vibecheck/graph/extractors/services.py:126-137`, `src/vibecheck/graph/extractors/services.py:293-307`

**Evidence:** `_provider_service()` performs substring matching on arbitrary callee names. `call_openai_helper()` is recorded as `service="openai"` with `confidence="high"`; `google.cloud.storage.Client()` is recorded as Gemini. JS property roots have the same ambiguity.

**Reproduction:** `extract_service_calls()` on a file containing `call_openai_helper()` returns `ServiceCall(service='openai', callee='call_openai_helper', confidence=HIGH)`, which the builder turns into a `calls_external` edge.

**Fix:** Match only imported provider bindings and exact SDK roots/classes. Restrict Google handling to explicit `google.generativeai` or `google.genai` bindings.

#### I5 — Any `.from("...")` call becomes a high-confidence Supabase query

**Confidence:** 97  
**Location:** `src/vibecheck/graph/extractors/database.py:301-356`

**Evidence:** The Supabase extractor accepts any method named `from` or `table` without checking the receiver or requiring a supported Supabase operation chain.

**Reproduction:** A JS file containing `const xs = Array.from("not_a_table");` produces `DbQuery(operation='unknown', tables=('not_a_table',), source='supabase')`; the builder emits `table:not_a_table` and a `queries_table` edge with confidence `high`.

**Fix:** Require a known Supabase client/import binding or a subsequent `select`/`insert`/`update`/`delete` chain before emitting a query. Add a regression for `Array.from()` and `Buffer.from()`.

#### I6 — Dynamic route paths are fabricated as high-confidence `/unknown` routes

**Confidence:** 96  
**Locations:** `src/vibecheck/graph/extractors/api.py:219-230`, `src/vibecheck/graph/extractors/api.py:301-309`

**Evidence:** Both Python and Express/Fastify route extractors synthesize `/unknown` when no literal path is available, then label the resulting route as `Confidence.HIGH`.

**Reproduction:** A Python function decorated with `@app.post(dynamic_path)` yields `RouteDef(path='/unknown', confidence=HIGH)`, producing an API route node and related edges for a route not present in `FileIndex`.

**Fix:** Do not emit a route node without observed literal path evidence. If unresolved routes must be tracked, represent them as a separate low-confidence or unresolved fact rather than a graph node.

#### I7 — Ambiguous Python imports resolve to an arbitrary file

**Confidence:** 93  
**Location:** `src/vibecheck/graph/extractors/python.py:188-196`

**Evidence:** The resolver returns one candidate whenever multiple indexed files match (preferring `__init__.py`), contradicting the frozen rule that ambiguous imports return `None`.

**Reproduction:** With both `pkg/mod.py` and `pkg/mod/__init__.py` present, `resolve_python_import(ImportRef(module='pkg.mod', ...))` returns `pkg/mod/__init__.py` instead of `None`.

**Fix:** Return a path only when `len(resolved) == 1`; otherwise return `None` and increment the unresolved-import count.

#### I8 — Reading order ignores findings supplied to `build_graph()`

**Confidence:** 97  
**Locations:** `src/vibecheck/graph/builder.py:698-701`, `src/vibecheck/graph/overlay.py:96-145`, `src/vibecheck/graph/analytics.py:285-395`

**Evidence:** `compute_analytics()` computes reading order before `apply_findings()` attaches findings, and `apply_findings()` does not recompute it. The required finding penalties/reasons in §6.5 are therefore absent from the normal builder pipeline.

**Reproduction:** Build a two-file graph with a `fix_now` finding on `b.py`. `build_graph(..., findings=(...))` gives both files score 5 with no reasons. Applying the finding via `apply_findings()` and calling `compute_analytics()` moves `b.py` to score 45 with `fix_now finding`.

**Fix:** Apply findings before `compute_analytics()`, or recompute reading order after overlaying findings. Add a builder test that passes findings and asserts rank, score, and reason changes.

### Minor

#### M1 — Prisma `updateMany`/`deleteMany` operations become `unknown`

**Confidence:** 99  
**Locations:** `src/vibecheck/graph/extractors/database.py:47-60`, `src/vibecheck/graph/extractors/database.py:376`

**Evidence:** `operation_name` is lowercased, but the operation map uses camelCase keys `updateMany` and `deleteMany`.

**Reproduction:** `extract_prisma_queries()` reports `operation='unknown'` for both `prisma.user.updateMany(...)` and `prisma.user.deleteMany(...)`.

**Fix:** Use lowercase keys `updatemany` and `deletemany`, and add case-insensitive Prisma operation tests.

## Live Command Summary

- `git status --short --branch`: clean branch `v2.1` at `f9b5c73`
- `git merge-base 910e5cc f9b5c73`: `910e5cc`
- `python3 -m pytest tests -q`: **917 passed, 1 skipped in 67.09s**
- `python3 -m pytest tests -v | tail -3`: **917 passed, 1 skipped in 66.96s**
- `ruff check src tests`: **All checks passed!**
- Graph sanity on `samples/messy_app`: **nodes=7, edges=5, flows=1, reading_order=2, clusters=2, incomplete=False, json_bytes=6138**
- Determinism (two builds, JSON bytes): **byte_equal=True**, SHA-256 `95aedf3a214df8026e5c7b2a5c1c1c6799d54b2268115bc2a3f878ad8b3b5001`

## Final Decision

**WAVE 1 MERGE READY: no**

## Round 2 re-review

**Review scope:** `f9b5c73..cda0a58` on branch `v2.1` (4 commits, fix diff `/tmp/v21-wave1-fix.diff`, 18 files, +1,336/-206)
**Date:** 2026-12-27

### Verdicts

- **Stage 1 — Spec compliance: FAIL** (all 10 Wave 1 findings are fixed, but new regression N1 breaks the "existing unprotected_routes findings unchanged" contract)
- **Stage 2 — Quality/security/maintainability: FAIL** (N1)
- **Finding status:** C1, I1–I8, M1 **FIXED**; 0 still open; **1 new Important (N1)**
- **WAVE 1 MERGE READY: no**

### Per-finding status

| Finding | Status | Verification |
|---|---|---|
| C1 | **FIXED** | `canonical_graph_text()` is applied to node/edge ids, files, labels, exports, env reads, warnings, target, reading-order symbols, flows, clusters, finding ids, and lens scorecards. Live spot-check with `AKIA1234567890B3VC` in a route path, filename, env name, and export produced no leak in graph JSON; the route node and API edge remained linked. Raw values are retained only for lookup keys. |
| I1 | **FIXED** | `HardcodedSecretsCheck` now checks `tree is None` instead of the dead `SyntaxError` handler. A malformed `.py` plus a valid secret file yields only the valid secret finding. Regression test added. |
| I2 | **FIXED (reported reproductions)** | `RouteDef` carries handler symbol + handler-span `end_line`; service calls carry per-function symbols. Express named handlers declared below the route are paid; an unrelated client above a plain route is not; Next App preserves per-method lines. **New regression N1** affects nested/same-file helpers. |
| I3 | **FIXED** | `session`, `jwt`, and `permission_required` are recognized by `is_guard_name`; Python and JS extraction plus route suppression are covered by parametrized tests. |
| I4 | **FIXED** | Provider matching uses exact SDK roots/imported bindings and explicit `google.generativeai`/`google.genai`. `call_openai_helper()`, `genai.helper()`, and `google.cloud.storage.Client()` no longer produce high-confidence calls. |
| I5 | **FIXED** | Supabase extraction requires a known client binding or a chained `select`/`insert`/`update`/`delete`; `Array.from`/`Buffer.from` produce no queries while real client/chained queries still extract. |
| I6 | **FIXED** | Python, Express, and Fastify route extractors skip routes without observed literal path evidence; no `/unknown` route nodes are fabricated. |
| I7 | **FIXED** | `resolve_python_import` returns a path only when exactly one candidate matches; ambiguous imports return `None` and increment `unresolved_import_count` (live check = 1). |
| I8 | **FIXED** | `build_graph` overlays findings before `compute_analytics()`. A `fix_now` finding on `b.py` now yields rank 1, score 45, reason `fix_now finding`. |
| M1 | **FIXED** | Prisma operation keys are lowercase; `updateMany`/`deleteMany` map to `update`/`delete` with case-insensitive tests. |

### New findings

#### N1 — Provider calls in nested or same-file helpers no longer mark routes as paid

**Severity:** Important (new regression)  
**Confidence:** 95  
**Locations:** `src/vibecheck/checks/unprotected_routes.py:79-97`, `src/vibecheck/graph/extractors/services.py:458-475`, `src/vibecheck/graph/extractors/api.py:500-590`

**Evidence:** The I2 fix makes service calls carry the innermost named function symbol, but `_route_is_paid()` skips any call whose symbol differs from `route.handler_symbol` and does not fall back to the route's recorded handler span. Therefore a provider call made through a nested function or a same-file helper is no longer associated with the route.

**Reproduction (Next App):** an `app/api/chat/route.ts` file defining `async function callModel()` that calls `openai.responses.create(...)` and an `export async function POST()` that calls `callModel()`:

- `910e5cc` (v2.0.1 baseline): `vibecheck.auth.unprotected-ai-route` at line 4
- `f9b5c73` (Wave 1 pre-fix): `vibecheck.auth.unprotected-ai-route` at line 4
- `cda0a58` (HEAD): only `vibecheck.auth.unprotected-mutating-route` at line 4

The same regression occurs for a FastAPI handler with a nested helper (`unprotected-ai-route` → `unprotected-mutating-route`). For a Next Pages API route that delegates to a same-file helper, HEAD emits no finding at all where baseline and `f9b5c73` emitted `unprotected-ai-route`.

**Fix:** Attribute a call to the route when its symbol is a function span nested inside the route handler span, or (for Next App/Pages) the route module; alternatively preserve the per-route handler body in `RouteDef` and scan that body, including nested definitions. Add Next App/nested-helper regression tests.

### Live command summary

- `git status --short --branch`: clean branch `v2.1` at `cda0a58`
- `python3 -m pytest tests -q`: **933 passed, 1 skipped in 68.65s**
- `python3 -m pytest tests -v | tail -3`: **933 passed, 1 skipped in 64.38s**
- `ruff check src tests`: **All checks passed!**
- C1 spot-check (route path with `AKIA…` token + filename/env/export): **raw_secret_in_json=False**, all node/edge/flow/cluster/reading-order fields clean
- Determinism (two builds, JSON bytes): **byte_equal=True**, 5,831 bytes
- Graph sanity on `samples/messy_app`: **nodes=7, edges=5, flows=1, reading_order=2, clusters=2, incomplete=False, json_bytes=6138**

## Round 2 Final Decision

**WAVE 1 MERGE READY: no**

## Round 3 re-review

**Review scope:** `39a1027..3e54c54` (N1 fix, `src/vibecheck/checks/unprotected_routes.py` + route tests)
**Date:** 2026-12-27

### Verdicts

- **N1 — FIXED**
- **Existing findings:** C1, I1–I8, M1 remain **FIXED**; 0 open; 0 new
- **Stage 1 — Spec compliance: PASS**
- **Stage 2 — Quality/security/maintainability: PASS**
- **WAVE 1 MERGE READY: yes**

### Verification

- `_route_is_paid()` now attributes paid calls for Next App/Pages modules (restoring baseline same-file helper semantics), matches handler symbols, and treats calls inside the route's recorded handler span (`route.line <= call.line <= route.end_line`) as belonging to that route while still excluding calls from unrelated handlers.
- Live reproductions all emit `vibecheck.auth.unprotected-ai-route`:
  - Next App `route.ts` with a same-file `callModel()` helper
  - Next Pages `pages/api/*.ts` with a same-file helper
  - FastAPI handler with a nested helper
  - Express named handler with a nested helper
  - An unrelated plain Express `/health` route is not marked paid by a sibling AI handler.
- Regression tests for all four helper scenarios were added in `tests/test_checks_v2_routes.py`.

### Live command summary

- `git status --short --branch`: clean branch `v2.1` at `3e54c54`
- `python3 -m pytest tests -q`: **937 passed, 1 skipped in 66.60s**
- `ruff check src tests`: **All checks passed!**

## Round 3 Final Decision

**WAVE 1 MERGE READY: yes**
