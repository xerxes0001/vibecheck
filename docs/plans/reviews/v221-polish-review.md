# VibeCheck v2.2.1 — Independent Polish Review

**Review scope:** `039dc41` → `aabe678` on branch `v2.2`
**Review package:** `/tmp/v221-polish.diff` (5,737 lines; SHA-256 `0af6761772ab3e5347a1a1f7d6953585155ebfd6b9ff7c42d05e50c9dd9f3fd8`)
**Date:** 2026-12-28

## Verdicts

- **Stage 1 — Spec compliance: PASS** (all seven claimed polish fixes are present in code, tests, and regenerated demo output)
- **Stage 2 — Quality/security/maintainability: FAIL** (two Important regressions in JavaScript classification and timeout-question grounding)
- **Findings:** 0 Critical, 2 Important, 0 Minor
- **RELEASE READY: no**

## Stage 1 — Spec Compliance

| Fix | Verdict | Verification |
|---|---|---|
| 1 — External-service failure questions | **PASS** | `_external_service_candidates` requires a `CALLS_EXTERNAL` edge whose target is an `EXTERNAL_SERVICE`; the regenerated Q4 names `example.invalid`, not a finding title. |
| 2 — Virtual/tiny cluster tradeoffs | **PASS** | `_tradeoffs_pool` filters non-directory and virtual clusters and falls back to small-app boundary/contract questions. Q5 and Q10 are application-level tradeoffs, not `(root)` or `External services` deployment splits. |
| 3 — Duplicate/self-referential subjects and flows | **PASS** | Subject identities are deduplicated by topic/target; module and route subjects are distinct; the flow trace is `static/app.js → GET /api/items (app.py) → example.invalid`; reading-tour self-targets are removed; environment reads are merged; external steps are not duplicated. |
| 4 — Category-specific security templates | **PASS** | Secrets, authentication, BaaS/RLS, and supply-chain branches are explicit. Security output contains no swallowed-error or debug-mode template contamination. |
| 5 — Canonical deduplication and operational grounding | **PASS** | `ruff S110` maps to swallowed-error at `fix_soon`; `Bandit B113` and reliability `missing-outbound-timeout` share one canonical family and merge; Q6/Q11 reference real operational files including `.gitignore`, `requirements.txt`, and `.env.example`. |
| 6 — Mermaid and client-layer rendering | **PASS** | Structural `<br/>` survives Markdown export without `&lt;br/>`; duplicate label/file pairs are suppressed; external edges render as `calls example.invalid`; `static/app.js` is in `Layer.CLIENT`. |
| 7 — Regression coverage and demos | **PASS** | `tests/test_v22_brief_polish.py` contains 13 tests covering the fixes; regenerated demo brief is byte-identical to a live regeneration and contains no machine paths. |

## Stage 2 — Findings

### Important

#### F1 — Server-side JavaScript that uses `fetch` is misclassified as client code

**Confidence:** 100

**Location:** `src/vibecheck/graph/node_builder.py:143-161`

**Evidence:** The new browser heuristic treats any JavaScript/TypeScript file containing `fetch` (or `navigator`, `alert`, and similar tokens) as `Layer.CLIENT` before the route-file check runs. This changes a pre-existing `pages/api/proxy.js` API route from `Layer.API` to `Layer.CLIENT`.

**Reproduction:** `_classify_file` on `pages/api/proxy.js` containing `fetch("http://x")` returned `(SERVICE_MODULE, CLIENT)` at HEAD; the same call at base `039dc41` returned `(SERVICE_MODULE, API)`. A server module at `src/clients/orders.js` using `fetch` likewise changed from `LOGIC` to `CLIENT`.

**Fix:** Check explicit `route_files`/API paths before inferring client code, and do not treat `fetch` or `navigator` alone as browser-only evidence. Prefer client directories or DOM-specific signals, then add regression coverage for a server-side `fetch` module and an API route proxy.

#### F2 — File-level timeout findings mark every external service in that file as untimed

**Confidence:** 100

**Location:** `src/vibecheck/brief/_question_architecture.py:28-32`, `src/vibecheck/brief/_question_architecture.py:55-58`

**Evidence:** `_external_service_candidates` collects only finding file paths, then sets `no_timeout` when `source.file in timeout_files`. If a file calls two external services and only one has `timeout=none`, both generated questions claim that their service has no timeout.

**Reproduction:** Adding a second `healthy.invalid` external edge (`timeout=2`) to the `messy_app` graph while retaining the single `example.invalid` timeout finding produced `no_timeout=True` for both candidates. The resulting review question would falsely state that `healthy.invalid` has no timeout.

**Fix:** Match the timeout finding by file **and** service (`finding.symbol` against the target label/id), or use only the edge's `timeout=none` metadata. Add a regression test with one timed and one untimed external call in the same file.

## Live Command Summary

- `python3 -m pytest tests -q`: **1272 passed, 1 skipped** in 226.95s.
- `ruff check src tests`: **All checks passed!**
- `brief samples/messy_app --offline --mode interview --markdown -`:
  - 1 flow, 2 reading steps, 12 questions, AI disabled.
  - No finding titles in failure questions, no `(root)`/`External services` tradeoff subjects, no `between X and X`, no duplicate question subjects, no `&lt;br/>`, no `timeoutnone`/`-requests.post` edge labels.
  - `static/app.js` appears in the Mermaid client lane and in the browser-client question.
- `scan . --offline --fail-on none --json -`: **0 fix-now, 0 fix-soon**, 18 minor; scan reports `incomplete=true` with 3 scanners skipped and 0 failed.
- `map . --offline --lens all --json /tmp/vc-self.json`: architecture **pass (100)**, boundaries **pass (100)**, reliability **pass (100)**, ops **warn (87)**; **0 cycles**, **0 orphans**.
- Demo artifacts: **0 machine-path matches** across the four `docs/demo` files; all 5 runtime inline JavaScript blocks pass `node --check`.
- `git diff --check 039dc41..HEAD`: clean.
- `git status --porcelain`: clean before writing this report.

## Final Decision

**RELEASE READY: no**

The polish implementation satisfies the seven requested fixes and all automated gates, but F1 and F2 produce incorrect client/API classification and false timeout statements outside the sample project. Fix both and add focused regressions before releasing v2.2.1.

## Round 2 Re-review

**Fix commit:** `cc90b0c` (`7721b89` → `cc90b0c`)
**Date:** 2026-12-28

### Verdicts

- **F1 — Server-side `fetch` classification:** **FIXED**
- **F2 — Timeout attribution:** **FIXED**
- **New findings:** 0 Critical, 1 Important
- **Stage 1 — Fix compliance:** **PASS**
- **Stage 2 — Quality/security/maintainability:** **FAIL** (F3 below)
- **RELEASE READY: no**

### Per-finding status

| Finding | Status | Verification |
|---|---|---|
| F1 — Server-side JavaScript using `fetch` classified as client | **FIXED** | Route-file detection now runs before inference; `fetch`/`navigator` were removed from browser-only signals. The new regression test verifies `pages/api/proxy.js` is `Layer.API`, `src/clients/orders.js` is `Layer.LOGIC`, and a DOM-using module is `Layer.CLIENT`. |
| F2 — File-level timeout findings mark every service as untimed | **FIXED** | Timeout findings are matched by file plus service identity, and external-subject deduplication chooses the longest matching label. The new regression test proves a timed service and an untimed service in the same file receive different questions. |

### Round 2 Finding

#### F3 — Broad `/api/` path check now misclassifies frontend components and static assets as API

**Confidence:** 100

**Location:** `src/vibecheck/graph/node_builder.py:139-144`, `src/vibecheck/graph/node_builder.py:151-160`

**Evidence:** The fix moved the broad `"/api/" in path` heuristic ahead of the Next.js-page, UI-suffix, and browser-path checks. A frontend component whose directory happens to be named `api` is now classified as `Layer.API` instead of `Layer.CLIENT`; route-file matching itself is precise, but the broad path fallback is not.

**Reproduction:** Building a graph containing `src/components/api/RequestForm.tsx` returned `(SERVICE_MODULE, Layer.API)` at `cc90b0c`; the same file at `7721b89` returned `(UI_COMPONENT, Layer.CLIENT)`. `static/api/widget.js` containing a DOM query likewise changed from `Layer.CLIENT` to `Layer.API`.

**Fix:** Keep exact `route_files` detection early, but retain UI-suffix and browser-path/DOM handling before the broad `/api/` fallback. Add regression coverage for a `.tsx`/`.jsx` component under an `api` directory and a static asset whose path contains `/api/`.

### Round 2 Live Command Summary

- `python3 -m pytest tests -q`: **1274 passed, 1 skipped** in 207.55s.
- `ruff check src tests`: **All checks passed!**
- `brief samples/messy_app --offline --mode interview --markdown -`:
  - 1 flow, 2 reading steps, 12 questions, AI disabled.
  - Output is byte-identical to both pre-fix `/tmp/v221-out.md` and `docs/demo/messy-app-brief-interview.md` (SHA-256 `62d7cda1d60dec02c5a2090fdb6b397f349095941397e4bd7c254dbb099f09f0`).
- `git diff --check 7721b89..cc90b0c`: clean.
- `git status --porcelain`: clean before writing this round-2 update.

### Round 2 Final Decision

**RELEASE READY: no**

F1 and F2 are genuinely fixed with focused regression tests, but the precedence change introduces F3, which regresses frontend/API classification. Correct the check ordering and add the missing classification regressions before release.

## Round 3 Verification

**Fix commit:** `5a04106` (`44b5df1` → `5a04106`)
**Date:** 2026-12-28

### Verdicts

- **F3 — UI/static assets under `api/` directories:** **FIXED**
- **New findings:** 0 Critical, 0 Important, 0 Minor
- **Stage 1 — Fix compliance:** **PASS**
- **Stage 2 — Quality/security/maintainability:** **PASS**
- **RELEASE READY: yes**

### F3 Verification

Exact route-file matching remains first, while the broad `"/api/"` fallback now runs after Next.js-page, UI-suffix, and browser-path/DOM detection. Direct checks confirm:

- `pages/api/proxy.js` → `Layer.API`
- `src/api/service.js` → `Layer.API`
- `src/components/api/RequestForm.tsx` and `Button.jsx` → `Layer.CLIENT`
- `static/api/widget.js` → `Layer.CLIENT`
- `src/clients/orders.js` using `fetch` → `Layer.LOGIC`

The new regression test covers the UI and static cases under `api/` directories. No new issue was introduced by the ordering change.

### Round 3 Live Command Summary

- `python3 -m pytest tests -q`: **1275 passed, 1 skipped** in 214.92s.
- `ruff check src tests`: **All checks passed!**
- `brief samples/messy_app --offline --mode interview --markdown -`:
  - 1 flow, 2 reading steps, 12 questions, AI disabled.
  - Output is byte-identical to the round-2 and demo briefs (SHA-256 `62d7cda1d60dec02c5a2090fdb6b397f349095941397e4bd7c254dbb099f09f0`).
- `git diff --check 44b5df1..5a04106`: clean.
- `git status --porcelain`: clean before writing this round-3 update.

### Round 3 Final Decision

**RELEASE READY: yes**

F1, F2, and F3 are all fixed with targeted regression coverage; the complete test suite, lint, and deterministic brief regression checks pass.
