# VibeCheck v2.2 — Independent Final Review

**Review scope:** `e23f4bd` (v2.1.0) → `bf29a0a` on branch `v2.2`
**Review package:** `/tmp/v22-final.diff` (62,388 lines; SHA-256 `354e9edae32b30aa6f04cb7a2c49eb3dff9f18c51dc4fdb2a96c0fce24c3310b`)
**Date:** 2026-12-27

## Verdicts

- **Stage 1 — Spec compliance: FAIL** (AI packet budget, MCP budget, and dry-run zero-network contract fail)
- **Stage 2 — Quality/security/maintainability: FAIL** (hard budgets are bypassable, one redaction gap, one dry-run privacy gap)
- **Findings:** 0 Critical, 3 Important, 3 Minor
- **RELEASE READY: no**

## Stage 1 — Spec Compliance

| Pillar / invariant | Verdict | Verification |
|---|---|---|
| P0 — Wave 1 decomposition, shared HTML assets, Mermaid cap, self-map/self-scan | **PASS** | Self-map architecture `pass (100)`, 0 findings, 0 cycles, 0 orphans; scan `0 fix_now / 0 fix_soon`; PrepTracker Mermaid is 51 lines; shared `_assets.py` is consumed by scan, map, and brief HTML. |
| P1 — Deterministic offline brief, schema 2.2, flows/tour/posture/questions, no new parsers | **PASS** | Schema, strict model round-trip, deterministic IDs, grounded question synthesis, and no-new-parser constraint verified by tests and source audit. |
| P2 — Opt-in AI coach, grounding, dry-run, chaos, interactive TTY drill | **FAIL** | The 24,000-character AI packet cap is bypassable (F1), and `--ai --ai-dry-run --interactive` reaches the live coaching path (F3). |
| P3 — 4-tab HTML, Markdown export, CLI flags and exit codes | **PASS*** | All flags, exit codes, stdout isolation, Markdown escaping, and the four-tab self-contained deck pass. Minor empty-state DOM-contract gap: F5. |
| P4 — MCP `vibecheck_brief`, docs, demo, version 2.2.0 | **FAIL** | The 32,000-character MCP payload cap is not guaranteed for valid large BriefReports (F2). Eight-tool discovery, version, docs, and demo otherwise pass. |
| Read-only target | **PASS** | CLI/MCP/red-team snapshot assertions show target bytes are unchanged; brief consumes `FileIndex` and existing graph/scan/lens data. |
| Universal zero-leak redaction | **FAIL** | Brief fields, HTML, Markdown, prompts, and MCP outputs are redacted, but `AIBriefStatus.provider` can retain a credential-shaped hostname in CLI JSON (F4). |
| Radical honesty | **PASS** | Deterministic and AI content are labelled; AI failures remain deterministic with `failed` status; incomplete inputs propagate. |
| Offline deterministic core | **FAIL** | Zero-key/offline brief works, but `--ai-dry-run` can still invoke AI coaching when combined with `--interactive` and `--ai` (F3). |
| Self-contained HTML | **PASS** | One exact CSP, no external URLs/assets, safe JSON embedding, no `innerHTML`, WCAG/overflow Playwright audit passed. |

## Stage 2 — Findings

### Important

#### F1 — `build_ai_coach_packet` can exceed the hard 24,000-character packet budget

**Confidence:** 100

**Locations:** `src/vibecheck/brief/_ai_coach_packet.py:58-68`, `src/vibecheck/brief/_ai_coach_packet.py:274-284`, `src/vibecheck/brief/_ai_coach_common.py:89-112`

**Evidence:** `_allowed_routes(graph)` returns every flow route, and both `allowed_routes` and `graph.routes` receive the complete list. `_bound_payload` only removes file excerpts/files, then trims graph nodes/flows; it never trims route or other string lists. A valid graph with 1,500 routes produced a packet payload of **193,415 characters** against the specified 24,000-character cap.

**Reproduction:** Build a brief from the shared fixture, replace `graph.flows` with 1,500 unique `RequestFlow` records, call `build_ai_coach_packet(...)`, and serialize `packet.payload` with `sort_keys=True, separators=(",", ":")`. Observed: `budget=24000`, `actual=193415`.

**Fix:** Reserve routes as a bounded resource and trim/dedupe them (and all other unbounded arrays, including node exports/env lists) until the serialized payload is `<= 24_000`. Add a regression test with many long routes and a final serialized-size assertion.

#### F2 — MCP 32,000-character budget is not guaranteed by `_trim_brief_payload`

**Confidence:** 100

**Locations:** `src/vibecheck/mcp_tools/tools_brief.py:220-237`, `src/vibecheck/mcp_tools/tools_brief.py:270-341`

**Evidence:** The trimmer bounds selected string lengths but never bounds array cardinalities such as `overview.env_contract_summary`, `grounded_files`, or `grounded_routes`. After all documented trim stages it returns the payload without a final `<= budget` check or fallback. A valid schema-2.2 BriefReport containing 1,500 environment-contract entries returned **82,649 characters**, marked `incomplete=true`, from a function whose stated budget is 32,000.

**Reproduction:** Take a valid `sample_brief` payload, set `overview.env_contract_summary` to 1,500 normal strings, and call `_trim_brief_payload(payload)`. Observed: `original=93688`, `trimmed=82649`, `budget=32000`, `env_count=1500`.

**Fix:** Extend the deterministic trim sequence to truncate/cap every list (overview, references, posture lists, warnings) and repeat until a final assertion/fallback guarantees `_serialized_size(payload) <= budget`. Keep the payload schema-valid and add an over-budget list-cardinality regression test.

#### F3 — `--ai-dry-run` does not guarantee zero network calls in interactive mode

**Confidence:** 100

**Locations:** `src/vibecheck/cli_brief.py:166-203`, `src/vibecheck/_cli_brief_support.py:210-225`, `src/vibecheck/brief/ai_coach.py:121-187`

**Evidence:** `_validate_flag_combinations` permits `--ai --ai-dry-run --interactive`. The command then passes `ai=True` to `_run_interactive`, which constructs `coaching_func` without receiving `dry_run`; the interactive drill invokes `coach_answer` after a typed answer, and `coach_answer` constructs a provider client. A patched `coach_answer` was called (`coach_ok`, 3 bullets) during `brief samples/messy_app --offline --ai --ai-dry-run --interactive`, even though dry-run promises zero network calls. Additionally, human-mode `--ai-dry-run` never renders `render_ai_dry_run`, so README/brief-doc claims that it "shows" the packet are not met.

**Fix:** Reject `--ai-dry-run` with `--interactive` or pass a dry-run guard through to `coach_answer` and never call the provider; surface the packet or explicitly align documentation. Add a CLI regression test that fails if the coach is invoked under `--ai-dry-run`.

### Minor

#### F4 — `AIBriefStatus.provider` is not redacted

**Confidence:** 99

**Locations:** `src/vibecheck/brief/ai_coach.py:252`, `src/vibecheck/brief/ai_coach.py:282`

**Evidence:** `provider_label(settings)` is stored without `redact_text`. A provider hostname containing a credential-shaped value (`sk-live-1234567890abcdef.example.com`) produced that value verbatim in `ai_status.provider` and in `brief_to_json(out)`, violating the universal zero-leak redaction invariant.

**Fix:** Wrap `provider_label(settings)` with `redact_text` in both failure and success paths and cover the provider field in the redaction tests.

#### F5 — Empty HTML briefs omit required container IDs

**Confidence:** 100

**Locations:** `src/vibecheck/report/_brief_html_sections.py:39-40`, `src/vibecheck/report/_brief_html_sections.py:145`, `src/vibecheck/report/_brief_html_sections.py:217`

**Evidence:** When a report has no flows, reading steps, or questions, the renderer emits only an empty-state paragraph instead of an element with `id="vc-flow-list"`, `id="vc-reading-tour"`, or `id="vc-question-deck"`. Rendering `BriefReport()` produced `False` for all three required IDs.

**Fix:** Always emit a container element with the required ID and place empty-state text inside it; use the same container around populated lists/cards.

#### F6 — Five new `noqa` suppressions were added

**Confidence:** 100

**Locations:** `src/vibecheck/_cli_brief_support.py:138`, `src/vibecheck/brief/engine.py:38`, `src/vibecheck/brief/interactive.py:73`, `src/vibecheck/brief/questions.py:113`, `src/vibecheck/mcp_tools/tools_brief.py:144`

**Evidence:** Counted `noqa`/`eslint-disable` matches across tracked `src` and `tests` files: base `51` → HEAD `56`. The five new suppressions are `# noqa: BLE001` or `# noqa: TRY004` in new brief/AI code, violating the review hygiene gate.

**Fix:** Replace broad exception catches or narrow their exception types, or eliminate the type-check suppressions with typed helpers; add no further suppression. Keep only pre-existing/moved suppressions.

## Live Command Summary

- `git status --porcelain`: clean before writing this review.
- `python3 -m pytest tests -q`: **1251 passed, 1 skipped** in 211.32s.
- `python3 -m pytest tests -v | tail -3`: **1251 passed, 1 skipped** (`test_packaging.py:325`, Docker smoke is opt-in via `VIBECHECK_DOCKER_SMOKE=1`).
- `pytest tests/redteam/test_v22_playwright_audit.py -v -rs`: **1 passed** (live Chromium interaction/contrast/overflow audit).
- `ruff check src tests`: **All checks passed!**
- `PYTHONPATH=src python3 -m vibecheck map . --offline --lens all --json /tmp/vc-self.json`:
  - 256 nodes / 906 edges
  - architecture `pass (100)`, `finding_count=0`
  - `cycle_count=0`, `orphan_node_ids=[]`, `incomplete=False`
  - boundaries `pass (100)`, ops `warn (87)`, reliability `pass (100)`
- `PYTHONPATH=src python3 -m vibecheck scan . --offline --fail-on none --json -`:
  - **0 fix-now, 0 fix-soon**, 18 minor; 3 external scanners skipped (scan intentionally incomplete)
- `PYTHONPATH=src python3 -m vibecheck brief samples/messy_app --offline --mode interview --markdown -`:
  - 1 flow, 2 reading steps, 12 questions, AI disabled
  - stdout begins with `# VibeCheck Brief — messy_app`; summary/diagnostics remain on stderr
- `PYTHONPATH=src python3 -m vibecheck brief samples/clean_react_vite_ts --offline --lens all --json -`:
  - schema 2.2, 15,349 bytes, 0 flows, 6 reading steps, 11 questions, 4 scorecards, 34 Mermaid lines
  - no `/root`, `/home/`, `/tmp/`, or fixture-secret markers
- PrepTracker (`/tmp/preptracker-LMlQ`): 8 reading steps, 12 questions, **51 Mermaid lines** (`<= 200`)
- Demo `docs/demo/messy-app-brief.html`:
  - one exact CSP, 4 script elements (1 JSON payload + 3 inline JS), no external URLs or machine paths
  - all inline JS passes `node --check`; Playwright audit passed
- MCP smoke:
  - 8 tools, including `vibecheck_brief`
  - `samples/messy_app` interview payload: 15,058 characters, schema 2.2, `isError=false`
- Source size:
  - Python files/LoC: **93 / 33,041** at base → **233 / 39,534** at HEAD
  - all tracked files under `src/vibecheck`: 100 → 241
- Hygiene:
  - `git diff --check e23f4bd..HEAD` reports pre-existing/new trailing whitespace and blank-line-at-EOF issues in multiple new modules; Ruff is clean.
  - No new `eslint-disable` suppressions; 5 new Python `noqa` suppressions (F6).

## Final Decision

**RELEASE READY: no**

The v2.2 feature set, decomposition, demo, tests, and most security controls are in good shape, but the three Important contract violations above must be fixed and re-verified before release. Do not merge `v2.2` into `main` from this review.

## Round 2 re-review

**Review scope:** `bf29a0a..d8decac` on branch `v2.2` (commits `f22d9c8`, `abc699f`, `a8a2ae3`, `3fe9182`, `a7d971a`, `420a5d8`, `d8decac`)
**Date:** 2026-12-27

### Verdicts

- **F1–F6:** **FIXED**
- **Still open:** 0
- **New findings:** 0
- **Stage 1 — Spec compliance: PASS**
- **Stage 2 — Quality/security/maintainability: PASS**
- **RELEASE READY: yes**

### Per-finding status

| Finding | Status | Verification |
|---|---|---|
| F1 — AI packet exceeded 24,000 characters | **FIXED** | `_payload_bounds.py` now caps/dedupes packet lists and shrinks lists/strings deterministically; `_ai_coach_packet.py` bounds routes to 32 and rebuilds packet metadata from the bounded payload. Re-ran the 1,500-route reproduction: payload **12,326** characters (`<= 24,000`). New tests cover long routes and oversized node/question lists. |
| F2 — MCP payload exceeded 32,000 characters | **FIXED** | `mcp_tools/_brief_trim.py` caps every brief list, shrinks list tails, truncates unprotected strings with schema enums preserved, and raises rather than returning an over-budget payload. Re-ran the 1,500-env-entry reproduction: payload **15,960** characters (`<= 32,000`), `incomplete=true`, strict schema round-trip valid. Regression test verifies all large lists and schema validity. |
| F3 — `--ai-dry-run` could invoke live coaching | **FIXED** | `_validate_flag_combinations` now rejects `--interactive` with `--ai-dry-run` (exit 2), and human-mode dry-run renders the bounded packet without constructing a client. Verified direct validation, patched-TTY CLI invocation (exit 2, no coach call), and human output (`AI dry run: ... 0 network calls`). |
| F4 — Provider metadata could leak a credential-shaped hostname | **FIXED** | Both success and failure paths in `brief/ai_coach.py` now pass `provider_label(settings)` through `redact_text`. Reproduction produced `sk-l************cdef.example.com`; the credential no longer appears in JSON. Regression test covers both paths. |
| F5 — Empty HTML omitted required container IDs | **FIXED** | Empty states now retain `#vc-flow-list`, `#vc-reading-tour`, and `#vc-question-deck`. Verified with `render_brief_html(BriefReport())` and added test assertions. |
| F6 — Five new `noqa` suppressions | **FIXED** | Broad catches and type-check suppressions were replaced with explicit exception tuples / coercion helpers. Tracked `noqa`/`eslint-disable` count is **51 at base and 51 at HEAD**. Ruff remains clean. |

### Live Command Summary

- `python3 -m pytest tests -q`: **1259 passed, 1 skipped** in 198.98s (the skip is the opt-in Docker smoke test).
- `ruff check src tests`: **All checks passed!**
- F1 spot check (1,500 routes): **12,326 / 24,000 chars**
- F2 spot check (1,500 env entries): **15,960 / 32,000 chars**, schema 2.2 valid
- F3 spot check: `--ai --ai-dry-run --interactive` **exits 2**; human `--ai-dry-run` reports **0 network calls**
- Suppression count: **51 → 51**
- `git diff --check bf29a0a..HEAD`: clean
- Working tree before committing this review: only the requested untracked review document

### Round 2 Final Decision

**RELEASE READY: yes**

All six Round 1 findings are fixed in code and covered by tests; no new issues were found. Do not merge `v2.2` into `main` as part of this review.
