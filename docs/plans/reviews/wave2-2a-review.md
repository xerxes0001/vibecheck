# VibeCheck v2.0 — Wave 2A Independent Review

- **Worktree:** `/root/vibecheck/.worktrees/2a`
- **Branch:** `wave2-2a`
- **Range reviewed:** `b4dc137..f242047` (9 commits: manifest parsers → checks → hardening)
- **Requirements reviewed:** 2A Tasks 11–18 in `docs/plans/v2-implementation-plan.md`, `v2-architecture.md` §6 (frozen interfaces), §7 (workstream contracts), §8 (2A ownership), and `v2-master-directive.md` invariants.
- **Scope note:** Review-only; no product code was modified. This report is the only file added.
- **Review package:** `/tmp/wave2-2a.diff` (8,228 lines), read in full; all findings reproduced against the worktree.

## Verification commands

- `python3 -m pytest tests -q` — **318 passed, 2 failed**. Both failures are the explicitly excluded baseline ones (`tests/test_checks.py::test_every_check_fires_on_the_messy_sample` 8→13 check-count seam and the 2E-owned `tests/test_report_html.py::test_json_export_contains_every_field`); neither is counted below.
- `ruff check src/vibecheck/checks tests/test_checks_v2_*.py` — **All checks passed**.
- `git diff --check b4dc137..f242047` — clean.
- Ad-hoc probes (in a temp workspace, offline unless noted) confirmed each finding cited below. No network was used to validate findings.

---

## Stage 1 — Spec Compliance

**Verdict: FAIL**

| Task | Status | Assessment |
|---|---|---|
| 11 — Structured manifest/lockfile parsers | PASS | All nine formats parsed structurally (`tomllib`/`json`/bounded pnpm–yarn–JSONC readers); PEP 503 + scoped npm names preserved; deterministic sort; malformed YAML/JSONC produce a warning rather than a finding. |
| 12 — Slopsquatting / package intelligence | **FAIL** | Lookup, typosquat, `<30d` age, trusted globs, fixed endpoints, redirect guard and 4-worker bound are implemented and tested — but the offline typosquat feature is unreachable through the real scan path (S1-01). The registry cache is never wired from the check (S1-03). §7's `checks.package_intel.lookup_package` symbol is absent (S1-05). |
| 13 — Client-side secret exposure | PASS | All six public prefixes, provider literals (`sk-`, `sk_`, `AKIA`, DB URLs), Supabase `service_role`, `"use client"`/component paths, concatenation/comment negatives and masking are covered. Uses a JS tokenizer only, not Python AST (S1-06, minor). |
| 14 — BaaS misconfig | PASS | Firestore/storage/database rules (open, expired, safe) and SQL RLS / permissive-write-policy checks with positive/negative/adversarial fixtures. |
| 15 — Unprotected AI / mutating routes | PASS (presence & severities) | All seven frameworks recognised; paid route = `fix_now/high`, generic mutating = `fix_soon/medium`; inline/middleware/decorator guards and string-only "auth" negatives covered. Behaviour bugs are Stage 2 (I-01…I-03). PUT/PATCH are not exercised by fixtures (S1-04). |
| 16 — Auth, session, footguns | PASS | Mock comparison + admin fallback, JWT `verify_signature=False`/`alg=none`, insecure cookies (combined reasons, unique fingerprints), localhost URL (frontend only), negatives/adversarial all present and AUTH-categorized. |
| 17 — Container / deployment risks | PASS | Final-stage non-root USER, `:latest`, chmod 777, final-stage ENV/ARG secret (redacted), Python `shell=True`/f-string SQL/`Path(...) / request.args`, JS `exec`/template SQL/`path.join`, safe negatives. |
| 18 — Harden original nine checks | PASS (minor gaps) | All original checks now expose `CHECKS`/`RULE_METADATA`, canonical ids, confidence tiers, symbol anchors and tests; regression adversarial suite present. Three checks still build raw snippets without calling the redactor at check level (S1-06). |

### Stage 1 gaps

#### S1-01 (Critical) — Offline typosquatting never runs in a real offline scan

- **Location:** `src/vibecheck/engine.py:163-170`, `src/vibecheck/checks/nonexistent_packages.py:97-106`
- **Evidence:** `_check_task()` returns `SKIPPED` (`offline mode`) whenever `context.config.offline` and `check.name == "nonexistent-packages"`, before `check.run()` is ever called. Reproduced with `run_scan(tmp_dir, config=VibeCheckConfig(offline=True))` on a `requirements.txt` containing `reqeusts==2.31.0`: status is `skipped`, zero typosquat findings. The offline edit-distance logic only executes when `PackageIntel.run(..., offline=True)` is called directly (unit tests) or by a future caller.
- **Why it matters:** Task 12 Step 1 asserts "offline mode ... still detects edit distance 1–2 typos against the bundled curated list", and the master directive makes offline the zero-network core path. As shipped, `vibecheck scan --offline` silently produces no supply-chain signals at all.
- **Suggested fix:** Do not skip `nonexistent-packages` when offline. Let the check run and have it downgrade only the registry lookup to `SKIPPED` (already modelled by `PackageIntel.run(offline=True)`'s `package-registry` status). If Wave 1 ownership of `engine.py` blocks that, split an offline-only typosquat check out of `nonexistent-packages` so the engine's name-based skip cannot suppress it.

#### S1-02 (Important) — Manifest parse warnings never reach the report, and mutate a shared snapshot

- **Location:** `src/vibecheck/checks/manifest_parsers.py:57-58`, `src/vibecheck/checks/baas_misconfig.py:60-63`, `src/vibecheck/engine.py:480-509`
- **Evidence:** Both `_add_warning()` helpers assign `files.warnings = tuple(...)`. `build_profile()` copies `index.warnings` *before* checks run (`engine.py:480-482`), and `_run_tasks()` executes checks concurrently in a `ThreadPoolExecutor` (`engine.py:279-298`) against the one shared `CheckContext.files`. Running `run_scan()` on malformed `pnpm-lock.yaml`/`bun.lock` reports `profile.warnings == ()`, and the read-modify-write of `warnings` is a lost-update race whenever two checks parse manifests at once.
- **Why it matters:** Task 11 requires "return a warning rather than a finding for malformed YAML/JSONC"; the warning exists only on a transient object no user-facing report sees, and concurrent checks can drop each other's warnings.
- **Suggested fix:** Return warnings out of `run()` (or append them to a thread-safe collector owned by the engine), then fold them into the `ScanReport` profile/statuses after tasks complete. At minimum, do not mutate a shared `FileIndex` from checks.

#### S1-03 (Minor) — Online registry cache is not used by the check

- **Location:** `src/vibecheck/checks/nonexistent_packages.py:103-106`
- **Evidence:** `PackageIntel(...).run(specs, offline=context.config.offline, cache=None)` hard-codes `cache=None`, so the cache path tested in `test_package_intel_reuses_cache_for_identical_lookups` is dead in real scans (only the engine's findings cache helps, which does not cover changing manifests). Task 12 says package intelligence "Consumes: ... OS cache".
- **Suggested fix:** Pass the engine/OS cache store (or a registry-cache adapter) into `PackageIntel.run()`.

#### S1-04 (Minor) — Several required fixture cases are not exercised

- **Location:** `tests/test_checks_v2_routes.py`, `tests/fixtures/checks_v2/routes/`, `tests/test_checks_v2_deploy.py`
- **Evidence:** Task 15 Step 1 requires "each destructive verb": the fixtures only cover `POST` and `DELETE` — no `PUT`/`PATCH` anywhere in `tests/fixtures/checks_v2/routes` or the tests. Task 17's "safe scratch/stage examples" has no `FROM scratch` case (`grep scratch` returns nothing).
- **Suggested fix:** Add one PUT and one PATCH route fixture (and assert the rule fires) plus a `FROM scratch` negative.

#### S1-05 (Minor) — Architecture §7 named contract entry point is missing

- **Location:** `src/vibecheck/checks/package_intel.py` (`__all__` exports `LookupResult`, `PackageIntel`, `PackageLookup`, `cache_key`)
- **Evidence:** `v2-architecture.md` §7 says "Package intelligence is called only through `checks.package_intel.lookup_package`"; no such symbol exists. Task 12's more detailed interface (`PackageLookup.lookup`, `PackageIntel.run`) is honoured, so this is a doc/contract mismatch rather than a functional defect; downstream Wave 2C/3A callers following §7 would fail to import.
- **Suggested fix:** Add a thin `lookup_package(name, ecosystem, *, timeout=6.0, opener=None) -> LookupResult` helper (or amend §7).

#### S1-06 (Minor) — Check-level redaction and Python AST scope

- **Location:** `src/vibecheck/checks/placeholders.py:193`, `src/vibecheck/checks/orphan_api_routes.py:121`, `src/vibecheck/checks/debug_and_cors.py:94`, `src/vibecheck/checks/client_secret_exposure.py`
- **Evidence:** Task 18 says "route all snippets through the redactor". These three checks emit raw line snippets (`lines[line-1].strip()[:160]`, `raw[:120]`, `line.strip()[:120]`) and rely solely on the engine's later `redact_findings()`. A direct caller of `Check.run()` (allowed by the `Check` protocol) can receive an unmasked snippet if the line carries a secret (e.g. `fetch("/api/x?token=...")` for the orphan-route check). Separately, Task 13 mentions parsing Python AST for client-exposure; only the JS/TS tokenizer is used (public-prefix env vars are JS concepts, so this is acceptable but worth noting).
- **Suggested fix:** Call `redact_text()` in those three snippet constructions so the check boundary is self-consistent. Clarify Task 13's Python-AST expectation or drop it from the plan.

---

## Stage 2 — Code Quality, Security, and Maintainability

**Verdict: FAIL**

The architecture is clean (no eval/exec, bounded tokenizers, no unbounded file reads — everything goes through the bounded `FileIndex`, fixed HTTPS endpoints with redirect guard, masked outputs). However, several verified false positives/negatives in the new checks will make real-world scans either miss dangerous routes or drown users in wrong "fix_now" findings, and the hardcoded-secret hardening regresses a v1 detection.

### Important

#### I-01 — `api.post(...)` in frontend code is reported as an unprotected backend route

- **Location:** `src/vibecheck/checks/unprotected_routes.py:57`, `743-812`, `828-844`
- **Evidence:** `_ROUTER_WORDS` includes `"api"`, and `_scan_express_fastify()` treats any `.<verb>(...)` whose receiver identifier contains a router word as a route registration. In a client component, `api.post("/api/items", { name: "x" })` produces `vibecheck.auth.unprotected-mutating-route` ("Mutating route has no auth guard: POST /api/items"). Reproduced.
- **Suggested fix:** Distinguish server route registration from client HTTP calls: require a router construction in the same file (`express()`, `fastify()`, `const app = ...`), or exclude files that import axios/fetch client wrappers / contain `"use client"`. Prefer exact receiver names (`app`, `router`, `server`, `fastify`) over a substring match of `"api"`.

#### I-02 — Any FastAPI `Depends(...)` is treated as an auth guard

- **Location:** `src/vibecheck/checks/unprotected_routes.py:51`, `227-265`
- **Evidence:** `"depends"` is in `_AUTH_WORDS`, and `_python_has_guard()` returns True for any call whose name matches. A FastAPI route with only `db=Depends(get_db)` (no authentication at all) is silently suppressed: reproduced with a POST `/api/chat` calling `client.responses.create(...)` → `[]`. This turns the check off for the standard FastAPI DI pattern.
- **Suggested fix:** Do not treat bare `Depends`/`Security` as a guard. Only accept `Depends(get_current_user)` / `Security(verify_token)` when the resolved callable name itself matches an auth predicate, or a `request.user`/`current_user` attribute/param is present.

#### I-03 — Common `authMiddleware` routes and app-level `app.use(auth)` produce false positives

- **Location:** `src/vibecheck/checks/unprotected_routes.py:165-177`, `354-374`, `796-800`
- **Evidence:** `_name_is_guard("authMiddleware")` normalizes to `"authmiddleware"`, which is not in `_AUTH_WORDS` and is not exactly `"auth"`. `app.post("/x", authMiddleware, handler)` is reported as an unprotected paid route (reproduced), even though `authMiddleware` is the conventional Express name. Guards registered globally via `app.use(authMiddleware)` / `router.use(...)` are never in `context_tokens` (which is only the route call + handler body), so those routes are also flagged.
- **Suggested fix:** Recognise `auth` as a token/prefix inside guard names (`^auth`, `auth_middleware`, `authentication`, `require_auth` is already covered), and gather `app.use(...)`/`router.use(...)` middleware in the same file as a file-level guard context.

#### I-04 — Hardcoded-secret check regresses Python attribute assignments

- **Location:** `src/vibecheck/checks/hardcoded_secrets.py:83-108`
- **Evidence:** Only `ast.Name` targets are collected: `target_names = [target.id for target in targets if isinstance(target, ast.Name)]`. `self.api_key = "supersecretvalue123"` therefore yields no finding (reproduced), whereas the v1 regex (`name = "value"`) did flag it. Also misses subscript targets (`config["api_key"] = "..."`).
- **Suggested fix:** Collect dotted/subscript assignment targets (`self.api_key`, `config.api_key`, `config["api_key"]`) and match the final attribute/key name against `_SECRET_NAME`; add a regression test.

#### I-05 — Hardcoded-secret check flags short, empty and non-secret constant values as `fix_now`

- **Location:** `src/vibecheck/checks/hardcoded_secrets.py:46-48`, `99-109`
- **Evidence:** The v1 minimum-length filter (`{8,}`) was removed, and `_is_placeholder()` does not treat `""` or variable-name-like constants as non-secrets. Reproduced on the same file: `API_KEY = ""`, `TOKEN = "short"`, `TOKEN_HEADER = "Authorization"`, `PASSWORD_MIN_LENGTH = "8"` all produce `vibecheck.secrets.hardcoded` with severity `FIX_NOW` (Python and JS). `TOKEN_HEADER`/`PASSWORD_MIN_LENGTH` were already noisy in v1; empty/short values are a new regression.
- **Suggested fix:** Restore a sensible minimum literal length (e.g. skip values shorter than 6–8 chars unless they match a provider prefix), and reduce severity/confidence for short values (`Confidence.LOW`). Exclude clearly non-secret names (e.g. `*_HEADER`, `*_LENGTH`, `*_TTL`, `*_ALGORITHM`).

#### I-06 — Next.js `pages/api/*` server routes are reported as client-side secret exposure

- **Location:** `src/vibecheck/checks/client_secret_exposure.py:148-154`
- **Evidence:** `_is_client_file()` returns True for every path containing `/pages/`, including `pages/api/*` (server-only Next.js API routes). `pages/api/pay.ts` containing `process.env.STRIPE_SECRET_KEY` yields a `vibecheck.secrets.client-exposure` `fix_now` finding (reproduced). This affects the default Next.js Pages Router layout.
- **Suggested fix:** Exclude `/pages/api/` (and any `/_app`/`_document` server-only entrypoints if desired) from the client-file test; only treat `pages/` paths as client when not under `pages/api/`.

#### I-07 — Manifest/SQL warnings cannot reach the report (see S1-02); shared-state mutation is unsafe under the concurrent engine

- **Location:** `src/vibecheck/checks/manifest_parsers.py:57-58`, `src/vibecheck/checks/baas_misconfig.py:60-63`, `src/vibecheck/engine.py:279-298`, `480-509`
- **Evidence:** Reproduced `profile.warnings == ()` after scanning a repo containing malformed `pnpm-lock.yaml` + `bun.lock`; the `FileIndex.warnings` tuple assignment happens after `build_profile()` copied the tuple and is executed by a pooled worker alongside other checks sharing the same `FileIndex`.
- **Suggested fix:** see S1-02.

### Minor

#### M-01 — `env_files` treats any `env.X`/`env['X']` as an environment read

- **Location:** `src/vibecheck/checks/env_files.py:59-76`
- **Evidence:** `_javascript_env_names()` matches any identifier named `env` followed by `.IDENT`, so a local config object (`const home = env.HOME`) is reported as an undocumented env var (reproduced), and `Deno.env.get("X")` records `"get"` instead of `"X"`. v1 only matched `process.env`.
- **Suggested fix:** Require a known root (`process.env`, `import.meta.env`, `Deno.env.get(...)`/`Deno.env["..."]`) before treating the member as an env name.

#### M-02 — JS admin-fallback heuristic fires on ordinary role-option objects

- **Location:** `src/vibecheck/checks/auth_session.py:500-522`
- **Evidence:** Any `role: "admin"` property within 12 tokens of an identifier containing `user`/`auth`/`admin`/`fallback` is flagged `vibecheck.auth.mock-bypass` with `fix_now`. `const userRoles = [{ role: "admin" }, { role: "user" }];` produces a finding (reproduced). UI code commonly defines role lists.
- **Suggested fix:** Require the `role: "admin"` to be part of an assignment/fallback expression (assignment to a user/auth variable, `||`/`??` fallback, object passed to a login handler) rather than a bare options array; lower confidence when only the window heuristic matches.

#### M-03 — JSON cookie findings collapse to the first matching key line

- **Location:** `src/vibecheck/checks/auth_session.py:760-765`, `569-650`
- **Evidence:** `_json_line()` returns the first line containing `"<key>"`; the scanner deduplicates by `(file, line, canonical_rule_id)`. Two cookie entries in one JSON config point at the same line and collapse to one finding, and the reported line can be an unrelated earlier `"secure"` key.
- **Suggested fix:** Track the line from the JSON text by offset/occurrence count (similar to the SQL scanner's offset→line mapping) or scan per object literal, then deduplicate by object path.

#### M-04 — Docker ENV/ARG secret detection matches substrings like `TOKENIZERS_PARALLELISM`

- **Location:** `src/vibecheck/checks/deploy_config.py:22-26`, `106-119`
- **Evidence:** `_SECRET_NAME` matches `TOKEN`/`ACCESS_KEY` as substrings: `ENV TOKENIZERS_PARALLELISM=false` is reported as `vibecheck.deploy.secret-in-build-arg` (`fix_now`, reproduced).
- **Suggested fix:** Use word/token boundaries (`(?:^|_)TOKEN(?:_|$)` etc.) or only match the final segment after the last `_`/`-`, while keeping `API_KEY`, `ACCESS_KEY`, `PRIVATE_KEY`, `DATABASE_URL`, `PASSWORD` exact-segment matches.

#### M-05 — Typosquat detection ignores scoped npm packages

- **Location:** `src/vibecheck/checks/typosquat_data.py:124-138`
- **Evidence:** `closest_typosquat()` returns `None` for any name starting with `@` and skips scoped top-package candidates, so a typo of `@tanstack/react-query` (e.g. `@tanstack/react-qeury`) is never flagged even though the curated list includes scoped packages.
- **Suggested fix:** Normalize only the unscoped part or compare scope + package separately; include scoped candidates in the distance loop (scoped name length is fine with the current bounded Levenshtein).

#### M-06 — Raw snippets bypass check-level redaction in three legacy checks

- **Location:** `src/vibecheck/checks/placeholders.py:193`, `src/vibecheck/checks/orphan_api_routes.py:121`, `src/vibecheck/checks/debug_and_cors.py:94`
- **Evidence:** These construct snippets from raw source lines without calling `redact_text()`. The engine redacts before merge (`_check_task` → `redact_findings`), so scan output is safe, but the check's own return value can contain a secret (e.g. `fetch("/api/x?token=...")`). Violates Task 18's "route all snippets through the redactor".
- **Suggested fix:** Wrap snippet construction in `redact_text(...)`.

#### M-07 — Next.js Pages Router findings always point at line 1

- **Location:** `src/vibecheck/checks/unprotected_routes.py:703-740` (notably `721`)
- **Evidence:** `_scan_next_pages()` sets `line = tokens[0].line if tokens else 1` for every finding, so the report points users at the import/first line instead of the method check or provider call.
- **Suggested fix:** Record the line of the `req.method` comparison or the provider call token.

#### M-08 — Lockfile-version-1 `direct` flags and `package.json` context are not cross-referenced

- **Location:** `src/vibecheck/checks/manifest_parsers.py:441-459` (and `_parse_package_lock`)
- **Evidence:** In a repo with `package.json` + `package-lock.json` `lockfileVersion: 1`, `_parse_package_lock()` only uses the legacy `dependencies` branch and marks every package `direct=False`, even when `package.json` declares it directly. Reproduced with a v1 lockfile (all `direct=False`).
- **Suggested fix:** Accept the `npm_direct` map computed in `parse_manifests()` (already passed to `_parse_yarn_lock`) and use it to set `direct` and `version_spec` in the legacy branch.

#### M-09 — RLS enablement is matched by table name only, ignoring schema

- **Location:** `src/vibecheck/checks/baas_misconfig.py:335-341` (`enabled_tables`)
- **Evidence:** `_ENABLE_RLS` stores only `table`; an `ALTER TABLE private.orders ENABLE ROW LEVEL SECURITY` clears `public.orders` from `missing-rls`.
- **Suggested fix:** Key `enabled_tables` by `(schema or "public", table)`.

#### M-10 — `handled` set is dead code in Express/fastify scanning

- **Location:** `src/vibecheck/checks/unprotected_routes.py:745-747`, `805-809`
- **Evidence:** Every loop index is unique, so `key = index; if key in handled: continue; handled.add(key)` never skips anything.
- **Suggested fix:** Remove the unused set.

---

## Final verdict

**Stage 1: FAIL** (S1-01 Critical, S1-02 Important, plus minor gaps)
**Stage 2: FAIL** (I-01…I-07 verified Important false positives/negatives; M-01…M-10 minor)

**MERGE BLOCKED: yes**

The foundation is solid — bounded parsers, no network in checks except the bounded registry lookup, clean metadata/exports, full positive/negative/adversarial coverage for most features, and 318 passing tests — but the offline slopsquatting path is effectively dead in real scans and the route/secret heuristics have verified false positives/negatives that would either hide real vulnerabilities (FastAPI `Depends`, Python attribute secrets) or generate `fix_now` noise on normal code (`api.post` clients, `pages/api`, `authMiddleware`, empty/short constants). These are tractable fixes in 2A-owned files plus the Wave 1 engine wiring for S1-01/S1-02.

---

# Round 2 re-review

- **Fix commit:** `7d87a20` ("address wave 2A review findings") on `wave2-2a`
- **Range:** `f242047..7d87a20` (22 files, +562/−75)
- **Method:** diff inspected line by line, tests and new fixtures reviewed, and every prior finding reproduced against the worktree (offline unless noted). No 2A-owned finding is taken on trust from the commit message.

## Verification commands

- `python3 -m pytest tests -q` — **337 passed, 2 failed** (the same two accepted seam failures: `tests/test_checks.py::test_every_check_fires_on_the_messy_sample` and the 2E-owned `tests/test_report_html.py::test_json_export_contains_every_field`). Not counted.
- `ruff check src/vibecheck/checks tests/test_checks_v2_*.py` — **All checks passed**.
- Spot-checks (temp workspaces): offline engine still skips `nonexistent-packages`; frontend `api.post` clean; `authMiddleware` + `app.use(auth)` clean; `Depends(get_db)` now flagged; `self.api_key`/subscript secrets detected; empty/short/config constants clean; `pages/api` clean; `env.HOME` clean while `Deno.env.get("DATABASE_URL")` reported; `TOKENIZERS_PARALLELISM` clean; role-option array clean; two JSON cookies keep distinct lines/fingerprints; malformed-lockfile `report.profile.warnings` still `()`.

## Per-finding status

### Stage 1 gaps

| ID | Status | Evidence |
|---|---|---|
| S1-01 (Critical) — offline typosquat blocked by engine | **STILL OPEN — integration seam (tracked for Wave 3)** | `src/vibecheck/engine.py:163-170` is unchanged (Wave 1-owned); reproduced `run_scan(offline=True)` on `reqeusts==2.31.0` → `nonexistent-packages` status `skipped`, zero typosquat findings. Not a 2A-owned file; 2A's own `PackageIntel.run(offline=True)` remains correct and tested. |
| S1-02 (Important) — manifest warnings not in report / racy mutation | **PARTIALLY FIXED — 2A side fixed; engine propagation still a seam** | `manifest_parsers.py:58-66` now serializes mutation through `record_file_warning()` with an `RLock`; `baas_misconfig.py:60-62` uses it. The report propagation remains Wave 1-owned (`build_profile()` snapshots `index.warnings` before checks run): reproduced `report.profile.warnings == ()` for malformed pnpm/bun locks. Tracked for Wave 3. |
| S1-03 — registry cache not wired | **FIXED** | `nonexistent_packages.py:92,106-110` now passes an instance `_registry_cache` dict to `PackageIntel.run(...)`; covered by `test_nonexistent_packages_reuses_registry_cache_in_context_runs`. |
| S1-04 — missing PUT/PATCH/scratch fixtures | **FIXED** | `test_put_and_patch_routes_are_detected` + `scratch.Dockerfile` + `test_scratch_final_stage_needs_no_user_instruction`. |
| S1-05 — `lookup_package` missing | **FIXED** | Added `package_intel.lookup_package(...)` (§7 entry point) + `test_lookup_package_contract_delegates_to_package_lookup`. |
| S1-06 — check-level snippet redaction | **FIXED** | `placeholders.py:194`, `orphan_api_routes.py:122`, `debug_and_cors.py:95,129` now call `redact_text()`; `test_legacy_check_return_values_redact_their_own_snippets` verifies. Python-AST note for Task 13 accepted as not applicable (public env prefixes are JS-only). |

### Stage 2 findings

| ID | Status | Evidence |
|---|---|---|
| I-01 — `api.post(...)` frontend FP | **FIXED** | `unprotected_routes.py:182-184` `_is_router_receiver()` removes `"api"`; `test_client_api_post_helper_is_not_a_server_route` covers. Probe: `src/api.js` `api.post(...)` → `[]`. |
| I-02 — `Depends(get_db)` treated as auth | **FIXED** | Removed `depends`/`security` from `_AUTH_WORDS`; only `Depends(<auth callable>)` matches now; `test_depends_get_db_is_not_an_auth_guard` covers. Probe flags `vibecheck.auth.unprotected-ai-route`. |
| I-03 — `authMiddleware` / global middleware | **FIXED** | `authmiddleware`/`auth_middleware` etc. added and `_js_global_middleware()` collects `x.use(...)` args; `test_auth_middleware_name_and_app_use_guard_routes` covers. |
| I-04 — Python attribute/subscript secret regression | **FIXED** | `_target_secret_name()` handles `Attribute`/`Subscript`; `test_python_attribute_and_subscript_secret_assignments_are_detected`. Probe detects both. |
| I-05 — short/empty/constant secret FPs | **FIXED** | `_is_placeholder()` rejects `<8` chars and `_NON_SECRET_SUFFIX` excludes `HEADER`/`LENGTH`/`TTL`/`ALGO`/`FORMAT`/`PREFIX`/`PATTERN`; regression test covers Python + JS. Probe: clean. |
| I-06 — `pages/api/*` client exposure FP | **FIXED** | `client_secret_exposure.py:150-151` excludes `/pages/api/`; `test_pages_api_route_is_server_only_not_client_exposure`. Probe: clean. |
| I-07 — shared-state warning mutation | **FIXED (2A side); propagation remains seam** | Same as S1-02: lock added, no concurrent lost updates from 2A code; report propagation remains the Wave 1 seam. |
| M-01 — `env.X` FP | **FIXED** | Known roots only (`process.env`, `Deno.env`, `import.meta.env`), plus `Deno.env.get("X")`; `test_javascript_env_detection_requires_known_roots`. Probe: `env.HOME` clean, `DATABASE_URL` reported. |
| M-02 — JS role-option FP | **FIXED** | Admin fallback requires `\|\|`/`??` or direct assignment to `user`/`currentUser`/`authUser`/`adminUser`; `test_role_option_array_does_not_trigger_admin_fallback`. Probe: clean. |
| M-03 — JSON cookie line collapse | **FIXED** | Per-key line queue + path identity symbol; `test_two_json_cookie_objects_keep_distinct_lines_and_fingerprints`. Probe: distinct lines + fingerprints. |
| M-04 — `TOKENIZERS_PARALLELISM` Docker FP | **FIXED** | Segment-bounded `_SECRET_NAME` regex; `test_tokenizers_parallelism_is_not_a_secret_build_argument`. Probe: clean. |
| M-05 — scoped npm typosquat skipped | **FIXED** | Scope parity filter + scoped comparisons; `test_scoped_npm_typosquat_is_detected`. |
| M-06 — raw snippets in legacy checks | **FIXED** | `redact_text()` applied at check construction (placeholders/orphan/debug); test added. |
| M-07 — Next pages finding line 1 | **FIXED** | `_scan_next_pages()` records method-check / provider line; `test_next_pages_finding_points_at_method_check_not_line_one` (line 3). |
| M-08 — lockfile v1 `direct` flags | **FIXED** | `_parse_package_lock(..., npm_direct)` cross-references `package.json`; `test_lockfile_v1_direct_flags_use_package_json_context`. |
| M-09 — schema-insensitive RLS | **FIXED** | `enabled_tables` keyed `(schema, table)`; `test_private_schema_rls_does_not_clear_public_table`. |
| M-10 — dead `handled` set | **FIXED** | Removed; `_RATE_WORDS` / route scanning unchanged semantically. |

**NEW findings: none.** Residual notes (non-blocking): the in-memory registry cache is process-lifetime with no TTL (unknown results are not cached), and the `<8`-character placeholder cut-off trades a few short real secrets for noise reduction — both are reasonable choices.

## Integration seams (tracked for Wave 3, not 2A-owned)

1. **S1-01 — offline slopsquatting gated by the engine.** `src/vibecheck/engine.py:163-170` returns `SKIPPED` for `nonexistent-packages` whenever `config.offline` is set, so the bundled offline typosquat detector never runs in `vibecheck scan --offline`. 2A's check + intel are correct and tested directly; the Wave 3 integration pass should let the check run and downgrade only the registry lookup to `SKIPPED` (or split an offline typosquat check).
2. **S1-02 / I-07 — check warnings do not reach `ScanReport`.** `build_profile()` copies `index.warnings` before checks run (`engine.py:480-482`), and no post-check merge feeds check-generated warnings into the report. 2A's mutations are now lock-serialized and correct; the Wave 3/engine change should collect check warnings after task completion.

## Round 2 verdicts

- **Stage 1 — Spec Compliance: PASS** (all 2A-owned gaps fixed; the two remaining items are explicitly documented Wave 3 integration seams in Wave 1-owned `engine.py`).
- **Stage 2 — Code Quality/Security/Maintainability: PASS** (all 2A-owned findings I-01…I-07 and M-01…M-10 fixed; no new findings).
- **Findings by severity after round 2:** Critical 0 / Important 0 / Minor 0 (2A-owned).
- **Integration seams:** 2 (S1-01; S1-02/I-07) — tracked for Wave 3, not blocking this branch.

**MERGE BLOCKED: no**

