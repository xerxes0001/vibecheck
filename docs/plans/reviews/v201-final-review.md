# VibeCheck v2.0.1 — Independent Final Two-Stage Review

- **Repository:** `/root/vibecheck`
- **Branch / HEAD:** `v2` / `3304470` (`chore: v2.0.1 integration — seam fixes, dogfood cleanup, version bump`)
- **Base commit:** `24d587a`
- **Review date:** 2026-12-27 UTC
- **Scope:** `docs/plans/v2.0.1-hardening-plan.md` streams A–E, `docs/plans/v2-master-directive.md` invariants, `CHANGELOG.md` 2.0.1, and the 9,307-line `/tmp/v201-review.diff`.
- **Review mode:** independent, read-only on code; only this report was added.

> **Post-review confirmation (`798db42`):** PASS — the 4 inline suppressions were removed (HTTPS scheme-guarded opener, narrower `webbrowser.Error` catch, reverted `nosec` comments); re-verified `852 passed, 1 skipped`, `ruff` clean, dogfood `0 fix_now / 0 fix_soon / 7 minor`. **RELEASE READY: yes.**

## Verification command summary

| Command / check | Result |
|---|---|
| `python3 -m pytest tests -q` | **PASS** — exit 0; `852 passed, 1 skipped in 60.24s` (skip is the opt-in Docker smoke test). |
| `python3 -m pytest tests -v` | **PASS** — exit 0; `852 passed, 1 skipped in 60.41s`. |
| `ruff check src tests` | **PASS** — exit 0; `All checks passed!`. |
| `PYTHONPATH=src python3 -m vibecheck scan samples/clean_react_vite_ts --offline --no-cache --fail-on none --json -` | **PASS** — 0 findings; `eslint`, `ruff`, `bandit`, `gitleaks` all `ran` with 0 findings. TypeScript parser resolved at `/opt/node-v22.24.0-linux-x64/lib/node_modules/@typescript-eslint/parser/dist/index.js`. |
| `PYTHONPATH=src python3 -m vibecheck scan . --offline --fail-on none --json -` | **PASS (target met)** — 5 findings: **0 fix_now, 0 fix_soon, 5 minor**. Readiness is `FIX BEFORE LAUNCH` because offline mode legitimately marks 3 network scanners skipped (`incomplete: true`). Minors: `src/vibecheck/diff.py:14` (B404), `diff.py:254` (B603), `src/vibecheck/doctor.py:16` (B404), `doctor.py:327` (B603), `src/vibecheck/models.py:112` (B105). |
| PrepTracker scan (`/tmp/preptracker-LMlQ`, `--offline --fail-on none --json -`) | **PASS** — 475 indexed files, 76 findings (1 fix_now, 71 fix_soon, 4 minor). Required checks: **parse-error=0, no-undef=0, typosquat=0, `.vercel` findings=0**. File index contains 0 `.vercel` paths (892 paths on disk were excluded; ignored count 2 directory-level). |
| MCP budget smoke (`tools/call vibecheck_scan`, `samples/messy_app`, `offline=true`, `limit=5`) | **PASS** — 5 findings in `report.findings`; `pagination == {total_findings: 19, returned_findings: 5, truncated: true, next_offset: 5, omitted_by_severity: 0}`; `report.summary` still reports `total: 19, fix_now: 4, fix_soon: 12, minor: 3`; `exit_code: 1`. |
| `VIBECHECK_DOCKER_SMOKE=1 python3 -m pytest tests/test_packaging.py -k docker -q` | **PASS** — `8 passed, 12 deselected in 23.62s`; image builds, non-root user, all 7 scanners, TS parser, JSON/SARIF/HTML/prompt smoke green. |
| `--ai-dry-run` on all six samples | **PASS** — every sample returned valid JSON; AI status `skipped` (offline dry-run), 0 network calls, redacted token/file estimates. |
| Targeted AI chaos suite (`tests/e2e/test_ai_cli.py`, `tests/test_ai_reviewer.py`, `tests/test_ai_client.py`) | **PASS** — `48 passed in 7.52s`. |
| Targeted ESLint/ignore/filesystem suite (`tests/test_eslint.py`, `tests/test_eslint_sample.py`, `tests/test_ignore.py`, `tests/test_filesystem.py`) | **PASS** — `113 passed in 7.59s`. |
| `PYTHONPATH=src python3 -m vibecheck doctor --json` | **PASS** — `installed: 8, missing: 0`. |
| `git status --porcelain` | **PASS** — clean before this report was written; no tracked build/cache/test artifacts. |
| Suppression scan of `git diff 24d587a..HEAD` | **4 inline suppressions added**, all with justifications (see Low-01); **0** `eslint-disable`, `@ts-ignore`, `@ts-expect-error`, `semgrep-ignore`, `gitleaks:allow`, or new test skips. |

---

## Stage 1 — Spec Compliance

**Verdict: PASS**

### Stream A — TS/JSX ESLint support — PASS

- **Extensions:** `src/vibecheck/runners/eslint.py` `JS_EXTENSIONS` now includes `.ts/.tsx/.mts/.cts/.jsx`; `TS_EXTENSIONS` includes `.ts/.tsx/.mts/.cts`. `src/vibecheck/rules/eslint.config.mjs` adds `typescriptFiles` for `.mts/.cts` and JSX parser options for `.jsx`.
- **Parser resolution:** `_typescript_parser_path()` resolves `VIBECHECK_TS_ESLINT_PARSER` (file or package directory → `dist/index.js`) and global eslint prefix candidates.
- **Honest skip:** When no parser is present and only TS files exist the runner returns `ScannerState.SKIPPED` with a TypeScript-parser reason. When JS and TS coexist it scans JS and attaches the same visible reason to a `RAN` result. No `parse-error` findings are emitted for valid TS.
- **Globals:** `eslint.config.mjs` defines browser, DOM, service-worker (`clients`, `skipWaiting`, `importScripts`, `BroadcastChannel`), Node, ES2024, and Jest/Vitest/Mocha test-runner globals. `no-undef` remains enabled.
- **Sample + live check:** `samples/clean_react_vite_ts/` is a real React + Vite + TS + service-worker project (10 expected files). Live offline scan returned **0 findings**; direct `EslintRunner` run returned `RAN`, 0 findings; no `parse-error`/`no-undef`.

### Stream B — Build artifact excludes + direct-only typosquatting — PASS

- **Directories:** `src/vibecheck/ignore.py` extends `MANDATORY_EXCLUDE_NAMES` with `.vercel`, `.netlify`, `.output`, `.nuxt`, `.svelte-kit`, `.turbo`, `.parcel-cache`, `.vite`, `.expo`, `.wrangler`, `.astro`, `.cache`, `.ruff_cache`, `coverage`, `out`, `storybook-static`, `htmlcov`, `*.egg-info`.
- **Minified files:** `MANDATORY_EXCLUDE_FILE_GLOBS` adds `*.min.js`, `*.min.mjs`, `*.min.css`, `*.bundle.js`, `*.chunk.js`, `*.map`, applied to files only. `_is_protected_artifact_filename` keeps `.env*`, manifests (`package.json`, lockfiles, `pyproject.toml`, `requirements*.txt`, …) and config files (`*config.*`, `.eslintrc*`, …).
- **Path anchoring:** `_matches_mandatory_component` handles exact directory segments and globs; ancestor directories named `out`/`.vercel` do not suppress the scanned root (tests cover this).
- **Direct-only typosquatting:** `src/vibecheck/checks/package_intel.py` runs `closest_typosquat()` only when `spec.direct` is true. `manifest_parsers.py` now derives directness from direct manifests (`package.json`, `pyproject.toml`, `requirements*.txt`, workspace `package.json`) for `uv.lock`, `poetry.lock`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, and `bun.lock`. Transitive packages remain in records for online advisory checks only.
- **Allow-list:** `src/vibecheck/checks/typosquat_data.py` adds the planned npm/PyPI packages (`jiti`, `jsesc`, `tsx`, `tsup`, `esbuild`, `rollup`, `zod`, `clsx`, `cva`, `lucide-react`, `recharts`, `httpx`, `pydantic`, `uvicorn`, `starlette`, `pytest`, `ruff`, `mypy`, `typer`, `rich`, `vite`, `jest`, `react`, `click`, …) and restricts edit distance to 1 when either name is ≤ 4 characters.
- **Live evidence:** PrepTracker had **0 typosquat findings** and **0 `.vercel` paths** in the snapshot; regression tests confirm direct `reqeusts`/`expresjs` are still caught and transitive `jiti`/`jsesc` are not.

### Stream C — MCP budgeting + interactive HTML UX — PASS

- **MCP budget parameters:** `vibecheck_scan` and `vibecheck_verify` schemas include `limit` (integer 1–200, default 25), `offset` (≥0, default 0), `min_severity` (`fix_now|fix_soon|minor`), `summary_only` (default false). `_check_value` rejects wrong types, booleans, out-of-range values, and invalid enums before running a scan.
- **Pagination:** `src/vibecheck/mcp_tools.py` returns `{report, exit_code, pagination}` where pagination has `total_findings`, `returned_findings`, `truncated`, `next_offset`, `omitted_by_severity`. Only `report.findings` is windowed; `summary`, `readiness`, `scorecard`, and `exit_code` are computed from the full report. Live smoke confirmed `limit=5` on `samples/messy_app` and full-summary preservation.
- **CLI HTML UX:** `src/vibecheck/cli.py` adds `--html` (writes single-file HTML under the OS temp dir outside the target and prints `HTML report: <path>`) and `--open` (implies `--html` when `--out` is absent; browser opens only in interactive mode). `--html` + `--out` is a usage error. Temp filename is sanitized and includes a target-path digest.
- **TTY hint:** Exactly one hint is printed on interactive `scan` runs with no output flags: `Tip: add --html --open for an interactive report, or --prompt-bundle - for a paste-ready AI fix prompt.` It is suppressed for `--json -`, `--sarif -`, `--out`, `--html`, non-TTY, and CI environments (`CI`, `GITHUB_ACTIONS`, …). With `--json -`, the HTML path is sent to stderr so stdout stays pure JSON.
- **No unsolicited writes:** scans without output flags write nothing; live `--html` wrote `/tmp/vibecheck-messy_app-d97b57b77b52.html` (outside target) and left the target untouched.

### Stream D — Dogfood cleanup, lexer consolidation, dead code — PASS

- **Dogfood:** live self-scan produced **0 fix_now, 0 fix_soon, 5 minor**. Placeholder detection now recognizes `Protocol`/`TypedDict` contract methods, `@abstractmethod`, and Click command/group callbacks without silencing normal docstring-only functions (`tests/test_placeholders.py`, 8 tests). Deliberate cleanup blocks use `contextlib.suppress`; `swallowed-errors` does not flag them. URL open has an explicit HTTPS scheme validation helper.
- **Lexer consolidation:** new `src/vibecheck/checks/_js_lexer.py` (322 lines) provides `Token`, `iter_tokens`, `strip_comments_and_strings`, `lex_lines`, and `comment_lines`. Reused by `auth_session.py`, `client_secret_exposure.py`, `unprotected_routes.py`, `deploy_config.py`, `env_files.py`, `hardcoded_secrets.py`, `placeholders.py`, `swallowed_errors.py`, and `anticheat.py`. Four private copies of the tokenizer/comment stripper were removed.
- **Dead code / cleanup:** removed `_STDLIB_URLOPEN` test hook (tests now patch `OpenerDirector.open`), duplicate `_coerce_context` helpers, duplicate lexers, Python `assert`-as-validation in `diff.py`/`verify.py`/`filesystem.py`/`export/prompt_bundle.py`/`export/markdown.py`, and replaced swallowed `except: pass` with `contextlib.suppress`.
- **LoC metric:** non-blank Python LoC under `src/vibecheck` moved from **19,718 in 62 files** (base `24d587a`) to **20,020 in 63 files** (HEAD); net `src` diff is +1,431 / −878 lines. The net increase is driven by the new lexer and MCP/CLI features, while duplicated JS tokenization code was removed.
- **Remaining 5 minor dogfood findings:** Bandit B404/B603 on the bounded `subprocess` calls in `diff.py`/`doctor.py` and B105 on the anti-cheat `MOVED_SECRET` enum-like constant in `models.py`; these are the expected minors and are not fix-now/fix-soon false positives.

### Stream E — Docker, AI chaos, real-repo re-scan — PASS

- **Docker:** live opt-in smoke (`VIBECHECK_DOCKER_SMOKE=1`) passed 8 tests: multi-stage build, Gitleaks 8.30.1 + checksum, non-root `vibecheck` user, all 7 external scanners executable, bundled `@typescript-eslint/parser` loadable, both `pip check`s, `doctor --json` with 0 missing scanners, and JSON/SARIF/HTML/prompt outputs from a read-only sample mount.
- **AI chaos:** live/unit/e2e suite passed (`48 passed`): fenced JSON with preamble, unpreambled JSON, partial/malformed JSON, unknown severity rejection, outside/hallucinated paths, secret-like output redaction, HTTP 401/429/502/503, slow-stream timeout, unreachable endpoint. Static findings and readiness are unchanged; AI status/reason is truthful; no raw project or provider secrets appear in serialized output.
- **`--ai-dry-run`:** executed on every sample (`insecure_app`, `insecure_js`, `leaky_app`, `messy_app`, `vulnerable_js`, `clean_react_vite_ts`); all returned valid JSON with 0 network calls.
- **PrepTracker re-scan:** 1,234 files on disk, 475 indexed text files after standard excludes; produced 76 findings (1 fix_now, 71 fix_soon, 4 minor) versus the 126-finding baseline; required regressions are all zero (`parse-error=0`, `no-undef=0`, `typosquat=0`, `.vercel=0`).

### Invariants and release hygiene — PASS

- **Read-only targets:** scan/report paths never write into targets; `--html` only writes to the external temp path; Docker smoke mounts the sample read-only.
- **Zero secret leakage:** dogfood/PrepTracker/sample scans and AI chaos/redaction/MCP pagination tests found no raw secret values in any surface; snippets are masked consistently.
- **Radical honesty:** offline scans report `incomplete: true` and skipped network scanners explicitly; missing TS parser is reported as a visible reason rather than `parse-error`.
- **Plain English and offline deterministic core:** rule outputs remain plain-English; clean sample and core scans run with `--offline` and deterministic ordering.
- **Test integrity:** no tests were removed or weakened; the only deleted assertions were version/Gitleaks pins that were replaced with the 2.0.1/8.30.1 assertions. No new `skip`/`xfail` markers were added.

---

## Stage 2 — Code Quality, Security, and Maintainability

**Verdict: PASS**

No critical, high, or medium defects found in the v2.0.1 diff. Core security boundaries remain intact: bounded file/subprocess handling, argv-only scanner execution with `shell=False`, strict HTTPS/redirect validation, centralized redaction, and read-only target access.

### Critical

None.

### High

None.

### Medium

None.

### Low / Informational

#### Low-01 — Four inline lint suppressions were added (justified, but policy-relevant)

- **Locations:** `src/vibecheck/checks/nonexistent_packages.py:45` (`# nosec B310`), `src/vibecheck/cli.py:152` (`# noqa: BLE001`), `src/vibecheck/runners/base.py:15` (`# nosec B404`), `src/vibecheck/runners/base.py:304` (`# nosec B603`).
- **Evidence:** `git diff 24d587a..HEAD` contains exactly these four added suppression directives, all on new or modified lines. Each is paired with an inline justification and matching guard: `_is_https_url` validates the scheme before `urlopen`; `_open_report` is a best-effort browser call with redacted errors; `subprocess` is used only to launch built-in scanner binaries via an argv list with `shell=False` and process-group timeouts. The pre-existing `# type: ignore[arg-type]` on `Popen` was retained and extended with `# nosec B603`. No `eslint-disable`, `@ts-ignore`, `@ts-expect-error`, `semgrep-ignore`, `gitleaks:allow`, `pytest.mark.skip`, or `unittest.skip` suppression was added.
- **Assessment:** Not a release blocker. The security-sensitive suppression sites are guarded, and the 5 expected dogfood minors (including B404/B603 elsewhere) confirm suppressions were not applied broadly to force a clean scan.
- **Suggested follow-up:** If the team wants a strict zero-inline-suppression policy, move B404/B603/B310 exemptions into a documented, path-scoped Bandit configuration (or a shared `# nosemgrep`-style policy file) so self-scan output stays clean without per-line directives.

#### Info-01 — The remaining dogfood minors are expected and contain one known false positive

- **Locations:** `src/vibecheck/diff.py:14`, `diff.py:254`, `src/vibecheck/doctor.py:16`, `doctor.py:327` (Bandit B404/B603) and `src/vibecheck/models.py:112` (Bandit B105 on `MOVED_SECRET = "move...cret"`).
- **Evidence:** Dogfood live scan returns exactly these 5 minor findings; none are `fix_now` or `fix_soon`.
- **Assessment:** Matches the stated v2.0.1 target. No action required for this release; a future hardening pass can move the subprocess probes to `subprocess.run([...])`-only helpers or mark the enum constant with a justified Bandit exclusion if zero-minor dogfood becomes a goal.

#### Info-02 — `samples/vulnerable_js` has 0 findings offline (expected)

- **Location:** `samples/vulnerable_js/package.json`.
- **Evidence:** Offline scan reports 0 findings because the sample is an outdated `lodash` dependency and the only check that can detect it is `npm-audit`, which is correctly `skipped` with reason `offline mode`. The sample remains valid for online runs and offline pipeline tests should not treat this as a regression.
- **Assessment:** No code change needed.

---

## Release readiness

- **Stage 1 (Spec Compliance):** PASS
- **Stage 2 (Code Quality / Security / Maintainability):** PASS
- **Findings by severity:** Critical 0 / High 0 / Medium 0 / Low 1 / Info 2
- **Tests:** 852 passed, 1 skipped (opt-in Docker smoke; separately passed 8/8)
- **Ruff:** clean
- **Dogfood:** 0 fix_now, 0 fix_soon, 5 minor (as expected)
- **PrepTracker:** parse-error=0, no-undef=0, typosquat=0, `.vercel`=0

**RELEASE READY: yes**
