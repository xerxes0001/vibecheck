# VibeCheck v2.0 — Master Engineering Directive

Source: user directive, 2026-12-26. This document is the binding spec for the v2.0 upgrade.

## 0. Operating mandate
- Unlimited token and turn budget. Do not compress, rush, defer features, leave stubs (`pass`,
  `TODO`, `NotImplementedError`), or skip edge-case testing. Quality, architectural cleanliness,
  security rigor and real working code take absolute priority over speed.
- Superpowers workflow: brainstorming → writing-plans → using-git-worktrees →
  dispatching-parallel-agents / subagent-driven-development → strict TDD →
  systematic-debugging → two-stage code review → verification-before-completion →
  finishing-a-development-branch.
- Strict TDD: every check, parser, CLI flag, MCP tool, diff detector and report feature follows
  RED → GREEN → REFACTOR. Every custom check needs (a) a positive trigger fixture, (b) a negative
  clean fixture, (c) an adversarial/edge-case fixture.
- Two-stage independent review after every milestone: Stage 1 Spec Compliance, Stage 2 Code
  Quality / Security / Maintainability.

## 1. Non-negotiable invariants
1. Strictly read-only on target repos: never import, execute or evaluate target repository code,
   never install dependencies into the scanned project, never write reports or cache/state files
   inside the scanned folder unless the user explicitly passes an output path inside it.
2. Zero secret leakage everywhere: raw secret values must never appear unmasked in HTML reports,
   JSON outputs, SARIF files, terminal logs, prompt bundles, MCP tool responses, or outbound
   `--ai` payloads. Mask consistently (e.g. `AKIA************B3VC`) across both native checks and
   external scanner messages (including Bandit/Semgrep/Gitleaks quotes).
3. Radical honesty over false reassurance: if a scanner is missing, timed out, skipped, or
   inapplicable, explicitly report its status and reason. Never present an incomplete scan as
   "clean".
4. Plain English first: every finding explains where it is, what is broken, what bad thing can
   happen in real life, and how to fix it without assuming CWE/AppSec jargon.
5. Offline deterministic core by default: base `vibecheck scan <path>` stays fast, deterministic,
   functional without an LLM key or network (`--offline` guarantees zero outbound requests).

## 2. Required v2.0 features

### Pillar A — Core engine, schema, config & parallelism
- Canonical typed models (`src/vibecheck/models.py`): `Finding`, `ScannerStatus`, `ProjectProfile`,
  `ScanReport`, `VerifyReport`, `DeployReadiness`. Every finding gets a deterministic `fingerprint`
  (rule + normalized relative path + normalized code/symbol anchor) that survives small line shifts.
- Configuration & ignore system: `.vibecheckignore` (gitignore syntax) and `vibecheck.toml`
  (disable/tune rules, custom paths, severity thresholds, trusted internal packages). Always
  exclude standard vendor/build directories safely (`.git`, `node_modules`, `.venv`, `dist`,
  `build`, `.next`, `__pycache__`) and guard against symlink escape and huge binary files.
- Universal secret redaction layer (`src/vibecheck/redaction.py`): one redactor used by every
  output (findings, snippets, scanner stderr/stdout, HTML, JSON, SARIF, prompt bundles, MCP
  output, AI requests).
- Parallel execution & performance: independent scanners/checks run concurrently with strict
  per-runner timeouts, graceful cancellation, optional content-hash caching in the OS cache dir
  (never inside the scanned repo).

### Pillar B — Next-gen vibe-coding security & quality checks (the moat)
Preserve and harden the original 9 checks (AST/structured parsing + confidence tiers), and build:
1. Slopsquatting & supply-chain shield (upgrade `nonexistent-packages`): parse ALL modern
   manifests & lockfiles (`requirements.txt`, `pyproject.toml`, `uv.lock`, `poetry.lock`,
   `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`). When online
   (cached locally): flag (a) nonexistent/hallucinated packages, (b) newly registered packages
   (< 30 days on PyPI/npm), (c) typosquatting candidates (edit distance 1–2 from a curated
   top-packages list bundled offline).
2. Client-side secret & env exposure (`client-secret-exposure`): detect `NEXT_PUBLIC_*`, `VITE_*`,
   `REACT_APP_*`, `EXPO_PUBLIC_*`, `NUXT_PUBLIC_*`, `PUBLIC_*` variables whose names or values
   indicate private keys/secrets (`SECRET`, `PRIVATE`, `SERVICE_ROLE`, `API_KEY` paired with
   server-only providers like Stripe `sk_`, OpenAI `sk-`, Anthropic `sk-ant-`, AWS `AKIA`,
   database URLs). Detect Supabase `service_role` keys or server-only SDK secrets used inside
   client components (`"use client"`, `src/components/`, `pages/`, `app/` client files).
3. BaaS & database misconfigurations (`baas-misconfig`): Firebase `firestore.rules` /
   `storage.rules` / `database.rules.json` flag `allow read, write: if true`, `.read: true`,
   `.write: true`, expired/open catch-all rules. Supabase/Postgres SQL migrations flag
   `CREATE TABLE` in `public` schema lacking `ENABLE ROW LEVEL SECURITY` or defining
   `USING (true)` on write policies.
4. Unprotected mutating & wallet-draining LLM routes (`unprotected-routes`): detect backend API
   routes (Next.js App/Pages Router, Express, Fastify, FastAPI, Flask, Django) that call paid
   AI/payment APIs (`openai`, `anthropic`, `google.genai`, `replicate`, `stripe`) without
   recognizable auth checks or rate-limiting middleware. Detect destructive/mutating endpoints
   (`POST`/`PUT`/`PATCH`/`DELETE`) lacking auth guards (medium confidence + clear explanation).
5. Auth bypasses & production footguns (`auth-and-session-traps`): hardcoded mock auth/admin
   bypasses (`if token == "dev-secret"`, `user = {"role": "admin"}` fallback, JWT decoded with
   `verify_signature=False` or `alg: none`); insecure cookie settings (`httpOnly: false`,
   `secure: false`, `sameSite: "none"` without `secure`); hardcoded `localhost` / `127.0.0.1`
   API URLs left in frontend code.
6. Container & deployment traps (`deploy-config-risks`): `Dockerfile` missing non-root `USER`,
   secrets via `ENV`/`ARG`, `chmod 777`, `:latest` unpinned base images on production builds.
   Dangerous AI agent/tool glue: raw request params flowing into `subprocess(..., shell=True)`,
   raw SQL string formatting/f-strings, unvalidated file path joins (path traversal).

### Pillar C — Anti-cheat verification & diff engine (`vibecheck verify`)
- Command: `vibecheck verify <path> --against <prev-findings.json>` and `--git-base <ref>`
  (read-only `git diff`).
- Classify every finding: `FIXED`, `STILL_OPEN`, `NEW`, `CHEATED`.
- Anti-cheat detectors:
  1. Added linter/security suppressions: new `# noqa`, `# nosec`, `# type: ignore`,
     `// eslint-disable`, `/* eslint-disable */`, `// @ts-ignore`, `// @ts-expect-error`,
     `# semgrep-ignore`, `gitleaks:allow` on or adjacent to previously flagged lines.
  2. Swallowed exceptions: newly widened bare `except:` / `except Exception: pass` / empty `catch {}`.
  3. Test sabotage: deleting test files/functions, adding `@pytest.mark.skip`, `unittest.skip`,
     `it.skip`, `test.skip`, `xit`, or stripping assertions in the diff.
  4. Secret shell game: removing a secret from one file only to hardcode it in another
     tracked/unignored file or a `NEXT_PUBLIC_*` variable.
- Output an Anti-Cheat Scorecard in terminal, JSON, HTML, MCP responses.

### Pillar D — Agent-native ecosystem (MCP, prompt bundles, CI/CD)
1. Built-in MCP server (`vibecheck mcp`): standards-compliant stdio JSON-RPC 2.0, zero stdout
   pollution. Tools: `vibecheck_scan(path, offline=True, fail_on="fix_now")`,
   `vibecheck_verify(path, baseline_json, git_base=None)`, `vibecheck_explain_rule(rule_id)`,
   `vibecheck_check_packages(path, offline=False)`, `vibecheck_deploy_readiness(path)`.
   README MCP config snippets for Claude Code, Cursor, OpenCode, Windsurf.
2. Smart prompt bundle export `--prompt-bundle [path]`: token-efficient, file-grouped,
   dependency-ordered Markdown with actionable findings (`fix_now` then `fix_soon`), masked
   snippets, exact file/line targets, and explicit anti-cheat instructions.
3. Standards & CI: `--sarif <path>` valid SARIF 2.1.0; deterministic exit codes + `--fail-on
   {fix_now,fix_soon,minor,none}` (0 pass, 1 threshold exceeded or anti-cheat triggered, 2
   operational error); reusable GitHub Action (`action.yml`) + example workflow (PR scan, SARIF
   upload, Markdown PR summary comment).

### Pillar E — Optional semantic AI review layer (`--ai`)
- Strictly opt-in. Provider-agnostic OpenAI-compatible client via env vars
  `VIBECHECK_AI_BASE_URL`, `VIBECHECK_AI_API_KEY`, `VIBECHECK_AI_MODEL` (stdlib HTTP ok).
- High-leverage scope only: cross-file architectural flaws static analyzers miss (IDOR across
  route handlers and DB queries, missing webhook signature verification, flawed auth/billing
  state transitions, context-aware remediation prompts tailored to the framework).
- Hard privacy: redaction before constructing any LLM prompt; `--ai-dry-run` prints exact files,
  token estimates, redacted snippets without network call; `--ai-max-files` cap; structured JSON
  output parsing with graceful fallback.

### Pillar F — Upgraded interactive single-file HTML report & deploy readiness gate
- 100% self-contained single-file HTML, zero external CDN/fonts/network, strict XSS escaping
  (even if scanned repo contains `<script>` in filenames or code).
- Deploy Readiness banner: `READY TO SHIP` / `FIX BEFORE LAUNCH` / `DO NOT DEPLOY — CRITICAL
  LEAKS` with concrete reasons.
- Interactive UX (vanilla inline JS): filter pills by severity, confidence, category (Secrets,
  Auth, Supply Chain, BaaS, Quality) and free-text search; toggle Priority View vs Grouped-by-File;
  one-click "Copy All Fix-Now Prompt" + per-card "Copy fix prompt"; Anti-Cheat/Diff section for
  verify mode; dark/light theme toggle (CSS variables); high-contrast typography.

### Pillar G — Zero-friction distribution & repo presentation
- Clean `pyproject.toml` for `uvx vibecheck scan .` and `pipx install vibecheck`; optional
  dependency groups (`[dev]`, `[ai]`, `[mcp]` or zero-extra core).
- Enhanced `vibecheck doctor`: installed vs missing external scanners, which built-in checks
  cover each gap, exact OS-specific install commands, `--json`.
- Multi-stage `Dockerfile` bundling Python, Node and all 7 external scanners.
- README & docs overhaul: positioning, 30-second quickstart (uvx, Docker, CLI, MCP, GitHub
  Action), built-in vs external comparison, architecture diagram, sample HTML preview.
- `CHANGELOG.md`.

## 3. Remove / prune / refactor
1. Remove dead `--no-ai` no-op; replace with honest opt-in `--ai`.
2. Remove brittle line-number-only dedupe in `merge.py`; replace with canonical taxonomy +
   fingerprint dedupe (`canonical_rule_id`, normalized path, line-range overlap, source priority).
3. Remove fragile regex-only parsing where structural parsing belongs: Python `ast`, structured
   JSON/TOML/YAML/SQL/Dockerfile parsers, proper AST or hardened tokenizer for JS/TS.
4. Remove hard dependence on external binaries for core safety coverage: core secret detection,
   dangerous sink detection (`eval`, `exec`, `shell=True`, `innerHTML`,
   `dangerouslySetInnerHTML`, `verify=False`, `CORS=*`) and manifest inspection work with zero
   external binaries.
5. Remove flat severity outputs: separate `severity` (`fix_now` | `fix_soon` | `minor`) from
   `confidence` (`high` | `medium` | `low`).
6. Remove ad-hoc string-concatenated HTML assembly in favour of an auto-escaped renderer driven
   by the typed `ScanReport` schema.

## 4. Execution topology (4 waves)
- Wave 0 (sequential): Subagent-0A codebase audit; Subagent-0B architecture + implementation plan.
- Wave 1 (blocking): Core engine & schema (`models.py`, `config.py`, `redaction.py`, `merge.py`,
  parallel runner engine, remove `--no-ai`) + review.
- Wave 2 (parallel, isolated worktrees, disjoint file ownership):
  2A vibe-checks & slopsquatting; 2B anti-cheat & diff engine; 2C MCP, prompt bundle, SARIF, CI;
  2D semantic AI review; 2E report UI, packaging & DX.
- Wave 3: 3A integration, 3B red-team adversarial QA, 3C independent final two-stage review.

## 5. Definition of done
1. `python -m pytest tests -v` — 100% passing (original + new unit/integration/adversarial/MCP/
   SARIF/Anti-Cheat/AI-mock tests).
2. `vibecheck doctor` runs cleanly and reports exact scanner status + built-in fallback coverage.
3. `vibecheck scan` on every sample project with `--json`, `--sarif`, `--prompt-bundle`, `--offline`
   — zero crashes, valid JSON/SARIF, zero raw secret leaks.
4. `vibecheck verify` live demo on before/after fixture proving `FIXED` and `CHEATED`.
5. `vibecheck mcp` automated smoke test: JSON-RPC initialize + tools/list + `vibecheck_scan` stdio.
6. Dogfooding: `vibecheck scan . --offline` on this repo (output outside repo, e.g.
   `/tmp/vibecheck-self-report.html`); 0 `fix_now` findings, 0 leaked secrets, 0 placeholder stubs.
7. Clean `git status`; concise final engineering summary.
