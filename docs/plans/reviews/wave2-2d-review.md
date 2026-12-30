# VibeCheck v2.0 — Wave 2D Independent Review

- **Worktree:** `/root/vibecheck/.worktrees/2d`
- **Branch:** `wave2-2d`
- **Range reviewed:** `b4dc137..090da1c`
- **Review package:** `/tmp/wave2-2d.diff` (2,080 lines; SHA-256 `4619899cba023ee030ef65d9dec9742601e579fc3f3c74d8d80743a763babc69`)
- **Requirements reviewed:** Tasks 28–30 in `docs/plans/v2-implementation-plan.md`, `docs/plans/v2-architecture.md` §6.12/§7/§8, and Pillar E plus the zero-secret-leakage invariant in `docs/plans/v2-master-directive.md`
- **Scope note:** Review-only; no product code was modified. This report is the only file added.

## Verification commands

- `python3 -m pytest tests/test_ai_settings.py tests/test_ai_selection.py tests/test_ai_client.py tests/test_ai_reviewer.py -q` — **34 passed**.
- `python3 -m pytest tests -q` — **305 passed, 1 failed**. The sole failure is the expected 2E-owned `tests/test_report_html.py::test_json_export_contains_every_field` assertion and is not counted below.
- `ruff check src/vibecheck/ai tests/test_ai_settings.py tests/test_ai_selection.py tests/test_ai_client.py tests/test_ai_reviewer.py` — **passed**.
- `git diff --check b4dc137..090da1c` — **clean**.
- Targeted reproductions confirmed both findings below.

## Stage 1 — Spec Compliance

**Verdict: FAIL**

| Task | Status | Assessment |
|---|---|---|
| 28. Redacted AI file selection and dry-run | PASS | Selection is deterministic and capped, actionable files are prioritized by severity/category/path/line, binary and oversized files are excluded, source/findings/paths are redacted, target data is fenced as untrusted, token estimates are computed, and dry-run performs no network call or key lookup. |
| 29. Stdlib provider client and result validation | PASS | The client uses `urllib.request`, normalizes/validates the configured URL, blocks redirects, applies a timeout and 1 MiB response cap, performs no retries, requires a closed response schema, localizes candidates to indexed files and valid lines, bounds/redacts fields, caps severity/confidence, and returns `AIState.FAILED` with no findings on transport or parse errors. |
| 30. Connect AI review without weakening static policy | FAIL | Static findings retain merge priority, but deploy readiness is recomputed from merged AI findings rather than preserved from the static report (`I-01`). Dry-run metadata is not printed by the default CLI path, its string fallback is truncated to 300 characters, the structured payload is unwired, and the dedicated `AIState.DRY_RUN` state is unused (`I-02`). The planned `tests/test_ai_integration.py` file is absent; equivalent tests are folded into `tests/test_ai_reviewer.py`, but they do not assert readiness equality or exercise default CLI dry-run output. |

## Stage 2 — Code Quality, Security, and Maintainability

**Verdict: FAIL**

The AI package is well separated and its network, prompt-injection, redaction, and response-validation boundaries are strong. However, Task 30's readiness and dry-run integration paths are incomplete and violate the declared contract, so the change is not merge-ready.

Security review notes:

- Prompt construction re-fences content using a delimiter longer than every backtick run and keeps the configured API key out of messages.
- The client fixes request headers, rejects URL credentials/query/fragments, blocks redirects, bounds the response, applies a timeout, performs no retries, and redacts API-key-bearing exception text.
- Candidate parsing rejects unknown keys and unlocalized paths, bounds text and line ranges, redacts findings, and caps AI output at `fix_soon`/low confidence.
- AI findings cannot displace a canonical static finding because `ai` has the lowest source priority.
- No Critical security defect was found in the new client, prompt, selection, or candidate-validation code.

## Findings

### Important

#### I-01 — AI review changes deploy-readiness metadata despite the static-only contract

- **Location:** `src/vibecheck/engine.py:589-611`, `src/vibecheck/engine.py:387-427`
- **Description:** After merging AI findings, the engine calls `_build_readiness(merged_findings, incomplete)`. This recomputes counts and reasons from a mix of static and AI findings and marks readiness incomplete when the optional AI request fails. Task 30 requires readiness to be computed from the unchanged static findings and explicitly expects `report.readiness == static_report.readiness`.
- **Evidence:** With one static `fix_soon` finding and an AI candidate at another valid location, the static readiness had `fix_soon_count=1` and the merged report had `fix_soon_count=2`; the full `DeployReadiness` dataclass compared unequal. An AI transport failure also sets `incomplete=True` in the merged readiness.
- **Suggested fix:** Preserve the pre-AI `DeployReadiness` object unchanged and reset it when constructing the final report. Surface AI operational status only through `report.ai` and the AI `ScannerStatus` (or, if overall incompleteness must change, do so outside `DeployReadiness`). Add tests comparing full readiness equality for both a new AI finding and an AI failure.

#### I-02 — Dry-run metadata is truncated, unwired, and absent from default CLI output

- **Location:** `src/vibecheck/ai/reviewer.py:75-79`, `src/vibecheck/ai/reviewer.py:285-294`, `src/vibecheck/ai/reviewer.py:376-387`, `src/vibecheck/cli.py:388-391`
- **Description:** `render_dry_run()` produces the required file list, token estimate, and redacted snippets, but `_status()` stores it as a reason truncated to 300 characters. `dry_run_payload()` is never used by the engine or CLI. The CLI's ordinary path prints only the readiness label and finding counts, so a normal `--ai-dry-run` invocation shows no dry-run metadata at all. The dry-run status also returns `AIState.SKIPPED` instead of the defined `AIState.DRY_RUN`.
- **Evidence:** `vibecheck scan <target> --offline --ai-dry-run --fail-on none` exited successfully but printed no selected file count, token estimate, or redacted snippet. With four selected files, the serialized status reason was exactly 300 characters and listed only the first file. The dedicated `AIState.DRY_RUN` enum value has no production use.
- **Suggested fix:** Return or attach structured dry-run data containing every selected file, per-file/total token estimates, and redacted snippets; render it unconditionally for `--ai-dry-run` even when no report output flag is supplied. Use `AIState.DRY_RUN` and add a multi-file CLI regression test without `--json` that asserts all selected files are reported and no provider call occurs.

## Finding summary

- **Critical:** 0
- **Important:** 2
- **Total:** 2

## MERGE BLOCKED: yes

---

## Round 2 re-review — fix commit `dc04e7e`

**Scope:** Scoped verification of the two Round 1 findings against `090da1c..dc04e7e` in `/root/vibecheck/.worktrees/2d`. No product code was modified during this re-review.

### Verification commands

- `python3 -m pytest tests -q` — **307 passed, 1 failed**. The sole failure remains the expected 2E-owned `tests/test_report_html.py::test_json_export_contains_every_field` assertion and is not counted.
- `python3 -m pytest tests/test_ai_settings.py tests/test_ai_selection.py tests/test_ai_client.py tests/test_ai_reviewer.py -q` — **36 passed**.
- `ruff check src/vibecheck/ai tests/test_ai_settings.py tests/test_ai_selection.py tests/test_ai_client.py tests/test_ai_reviewer.py` — **passed**.
- `git diff --check 090da1c..dc04e7e` — **clean**.

### Per-finding status

| Finding | Status | Verification |
|---|---|---|
| I-01 — AI review changes deploy-readiness metadata | **DEFERRED — Wave 1 integration seam** | `src/vibecheck/engine.py` and `src/vibecheck/cli.py` are explicitly Wave 1-owned in `docs/plans/v2-architecture.md` §8, while the 2D ownership map is limited to `src/vibecheck/ai/*`, `tests/test_ai_*`, and `tests/fixtures/ai/*`. Rebuilding `DeployReadiness` after AI merge occurs inside `engine.py:589-611`; the 2D reviewer protocol receives the static report and cannot replace the engine's readiness construction. This is not fixable within 2D-owned files and must remain tracked for Wave 1/Wave 3 integration. |
| I-02 — Dry-run metadata truncated/unwired | **FIXED (2D-owned portion)** | `render_dry_run()` now emits complete redacted content and uses the full prompt token estimate; review dry-run status preserves the complete metadata without the 300-character reason cap; `dry_run_payload()` includes `total_token_estimate` and redacted snippets. New multi-file and long-snippet tests (`tests/test_ai_reviewer.py:308-355`, `tests/test_ai_selection.py:194-207`) pass. Default CLI printing remains a Wave 1 `cli.py` integration concern. The existing `dry_run` boolean truthfully distinguishes dry-run status; retaining `AIState.SKIPPED` is accepted by the current contract and tests. |

### Integration seam

- **I-01:** Wave 1 engine recalculates `DeployReadiness` from merged AI findings at `src/vibecheck/engine.py:589-611`. Preserving static readiness requires a Wave 1 engine change and regression coverage in Wave 3; it cannot be corrected by changing 2D-owned modules.
- **Dry-run rendering:** Wave 1 `cli.py` still needs to render the now-complete `report.ai.reason`/structured dry-run metadata on the default CLI path. The 2D-owned data is no longer truncated and is ready for that consumer.
- **Wave 3 action:** Track both seams and verify readiness equality plus default `--ai-dry-run` rendering when Wave 1 integration is updated.

### Round 2 verdicts

- **2D Stage 1 (owned scope): PASS** — I-02 is fixed; no remaining 2D-owned spec gap is blocking.
- **2D Stage 2 (owned scope): PASS** — focused tests and Ruff pass; no new Critical or Important issue was introduced.
- **Round 2 finding counts (2D-owned):** 0 Critical, 0 Important.
- **Open integration seam:** I-01 remains tracked for Wave 1/Wave 3; it does not block merging the 2D branch.

## MERGE BLOCKED: no
