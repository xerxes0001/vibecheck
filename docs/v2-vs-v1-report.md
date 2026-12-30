# VibeCheck v2.0 vs v1.0 — Full Change Report

> Comparing **v1** (`7f68821`, version `0.1.0`) with **v2** (`HEAD` on branch `v2`, version `2.0.0`).
> Repository: `xerxes0001/vibecheck`. Report generated from the code, the v1 audit
> (`docs/plans/v1-audit.md`), the v2 architecture (`docs/plans/v2-architecture.md`) and
> the test/verification results.

---

## 0. At a glance

| | v1 (0.1.0) | v2 (2.0.0) |
|---|---|---|
| Purpose | Friendly security/quality CLI for vibe-coded projects | Security, verification and deployment-readiness **engine** for AI-generated software |
| Source files | 28 Python files in `src/` (30 files incl. rules) | 62 Python files in `src/` (68 files incl. schemas/rules) |
| Source lines | 3,353 | 22,012 |
| Repo files | 56 | 340 |
| Commands | `scan`, `doctor` | `scan`, `verify`, `doctor`, `rules list/explain`, `mcp` |
| Built-in checks | 9 | 14 check families, 34 built-in rules |
| External scanners | 7 (required to be installed for coverage) | 7 (optional enhancers; core coverage works without them) |
| Tests | 71 | 697 passed, 1 skipped |
| Outputs | HTML (+ optional `findings.json`) | Terminal, JSON (schema 2.0), interactive HTML, SARIF 2.1.0, prompt bundle, Markdown PR comment, MCP responses |
| Exit codes | always 0 | 0 pass / 1 threshold or anti-cheat / 2 operational |
| Config | none | `vibecheck.toml` + `.vibecheckignore` + env + CLI |
| Secret handling | `masking.py` applied in some paths | universal `redaction.py` applied to every output and prompt |
| Parallelism | sequential | thread pool, per-runner timeouts, cancellation, content-hash cache |
| AI | `--no-ai` dead flag | opt-in `--ai`, `--ai-dry-run`, `--ai-max-files` |
| Agent integration | none | stdio MCP server (5 tools), prompt bundles, SARIF, GitHub Action |
| Anti-cheat | none | `vibecheck verify`: FIXED / STILL_OPEN / NEW / CHEATED |

---

## 1. The v1 baseline

v1 was a small, friendly CLI:

```
vibecheck doctor
vibecheck scan PATH [--out PATH] [--json] [--offline] [--no-ai]
```

**How v1 worked, end to end**

1. `detect(path)` produced a small dict of languages/frameworks/manifests by reading
   `pyproject.toml`, `requirements.txt`, `package.json`, else falling back to extensions.
2. Seven external scanners ran **sequentially** through one shared helper
   (`runners/base.py`): `ruff`, `bandit`, `pip-audit --disable-pip`, `gitleaks`,
   `semgrep`, `eslint`, `npm audit`. Each runner returned `ToolResult(status, findings,
   stdout, stderr, returncode)`.
3. Nine built-in checks ran after the scanners. Most were regex-over-lines
   (`hardcoded-secrets`, `placeholders`, `orphan-api-routes`, `env-*`,
   `debug-and-cors`) with a couple using `ast` for Python only.
4. `merge.dedupe_secrets()` collapsed same-line findings for secret and
   swallowed-error families only (by `(file, line, family)`; highest severity then
   tool priority wins).
5. `masking.py` provided `mask_secret()` (head 4 + stars + tail 4; short values fully
   starred) and `mask_quoted_secrets()` for scanner messages such as Bandit's.
6. The terminal summary printed the three buckets and the scanner table.
7. A self-contained single-file HTML report (`report/html.py`, inline CSS/JS,
   `html.escape`) was **always** written to `./vibecheck-report.html` (or `--out`).
   `--json` additionally wrote `findings.json` next to it. Writing inside the scanned
   folder was refused.

**v1 data model** (`models.py`)

```python
class Severity(str, Enum):  CRITICAL | HIGH | MEDIUM | LOW | INFO
class Confidence(str, Enum): HIGH | MEDIUM | LOW
@dataclass class Finding:
    id, tool, rule, title, severity, confidence,
    file, line, snippet, plain_explanation,
    what_could_happen, fix_prompt
```

**v1 limitations** (documented in `docs/plans/v1-audit.md`)

- The 9 built-in checks were regex-heavy: false positives from comments/strings/multiline
  syntax; only Python had AST parsing.
- Hard dependency on external binaries: without them the scan was mostly silent and
  always looked “clean” (statuses were only 4 strings, no `incomplete` concept).
- `--offline` only skipped the package-existence check; `pip-audit` and `npm audit`
  could still make network calls.
- Deduplication was line-number-only; moving a finding by one line broke any relation.
- Severity was a flat 5-level scale; a heuristic check had the same weight as a
  confirmed leaked key.
- Redaction was not a universal invariant: scanner stderr, snippets and paths could
  bypass it.
- No config, no ignore file, no baseline, no SARIF, no MCP, no prompt bundle, no
  verification workflow, no CI integration, no exit codes.
- The `--no-ai` flag was accepted and did nothing (the README said so).
- No caching, no parallelism, no timeouts beyond a fixed 60 s subprocess timeout.
- `merge.py` could drop distinct findings that happen to share a line.

---

## 2. What v2 is

v2 is a layered engine with the same product promise (plain-English, read-only,
offline-by-default) and a much larger surface:

```
vibecheck scan PATH        # scan, with configurable outputs and exit codes
vibecheck verify PATH      # compare against a baseline or git ref, detect cheating
vibecheck doctor           # scanner inventory + built-in coverage
vibecheck rules list       # canonical rule catalogue
vibecheck rules explain ID # plain-English explanation of one rule
vibecheck mcp              # stdio MCP server (JSON-RPC 2.0)
```

Non-negotiable invariants v2 enforces everywhere:

1. **Read-only on the target** — never imports/executes target code, never installs
   dependencies, never writes inside the scanned tree unless the user explicitly passes an
   output path inside it.
2. **Zero secret leakage** — one universal redactor for findings, snippets, scanner
   output, HTML, JSON, SARIF, prompt bundles, MCP responses and AI requests.
3. **Radical honesty** — missing/failed/skipped/timed-out scanners are reported with a
   reason; incomplete scans never read as clean.
4. **Plain English first** — every finding explains where, what, the real-world impact,
   and how to fix it.
5. **Offline deterministic core** — no network unless asked; `--offline` guarantees zero
   outbound requests.

---

## 3. Architecture & system design changes

### 3.1 Module layout

| Area | v1 | v2 |
|---|---|---|
| Models | `models.py` (12 fields) | `models.py` — `Finding`, `ScannerStatus`, `ProjectProfile`, `ScanReport`, `VerifyReport`, `DeployReadiness`, `AntiCheatScorecard`, `RuleMetadata`, `PackageCheckReport`, counters, enums, JSON round-trip helpers |
| Engine | none (logic lived in `cli.py`) | `engine.py` (orchestration, readiness, summary), `cache.py`, `filesystem.py`, `ignore.py`, `config.py` |
| Rules | none | `rules.py` (canonical taxonomy, rule metadata, 41 rules) |
| Redaction | `masking.py` | `redaction.py` (universal, idempotent) + `masking.py` compat |
| Checks | 9 modules | 14 modules + `manifest_parsers.py`, `package_intel.py`, `typosquat_data.py`, shared `checks/base.py` protocol |
| Runners | 7 modules + `base.py` | same 7 adapters, rewritten for isolation, bounded output, cancellation, explicit status, snapshot-only inputs |
| Verification | none | `verify.py`, `diff.py`, `anticheat.py`, `baseline.py` |
| Exports | `report/html.py` | `report/{html,text,json}.py`, `export/{sarif,prompt_bundle,markdown}.py`, `schemas/*.json` |
| Agent integration | none | `mcp_server.py`, `mcp_tools.py` |
| AI | none | `ai/{settings,selection,prompts,client,reviewer}.py` |
| DX | `doctor` in `cli.py` | `doctor.py` |
| CLI | `cli.py` | rewritten `cli.py` + `__main__.py` |

### 3.2 Layered design

```
                 ┌──────────────────────────────────────────────┐
                 │ CLI  (scan · verify · doctor · rules · mcp)  │
                 └──────┬───────────────┬───────────────┬────────┘
                        │               │               │
              ┌─────────▼────┐   ┌──────▼──────┐  ┌─────▼─────┐
              │   engine.py  │   │  verify.py  │  │  mcp_*    │
              │ run_scan()   │   │ diff + anti │  │ JSON-RPC  │
              └─────┬────────┘   │ cheat + base│  └─────┬─────┘
                    │            └──────┬──────┘        │
   ┌────────────────┴───────────┐      │          ┌────▼────────────────┐
   │ FileIndex (safe snapshot)  │      │          │ export/ (SARIF,     │
   │ + ignore + config + cache  │      │          │ prompt, markdown)   │
   └────┬───────────────┬───────┘      │          └─────────────────────┘
        │               │              │
   ┌────▼─────┐   ┌─────▼──────┐   ┌───▼──────────┐   ┌───────────────┐
   │ checks/  │   │ runners/   │   │ redaction.py │   │ ai/ (opt-in)  │
   │ 14 built │   │ 7 external │   │ one gateway  │   │ stdlib HTTP   │
   │ -in      │   │ subprocess │   │ for secrets  │   │ + dry-run     │
   └──────────┘   └────────────┘   └──────────────┘   └───────────────┘
```

Everything downstream (CLI, HTML/JSON/SARIF/prompt/MCP/AI) consumes **only the typed,
redacted `ScanReport` / `VerifyReport`** — not raw scanner data.

### 3.3 Scan data flow (v2)

1. **Resolve target** — a directory or a single file. Root is resolved once.
2. **Load config** — CLI > env (`VIBECHECK_*`) > `vibecheck.toml` > defaults.
   Unknown keys/types/out-of-range values are rejected (`ConfigError`).
   Target-root config may not raise limits above safe ceilings or relocate the cache.
3. **Build the ignore matcher** — `.vibecheckignore` (gitignore syntax, last match wins)
   plus built-in excludes (`.git`, `node_modules`, `.venv`, `dist`, `build`, `.next`,
   `__pycache__`, …), path-anchored so a parent directory called `build` does not exclude
   the scan root.
4. **Snapshot the target into `FileIndex`** — `lstat`, no-follow open, post-open `fstat`
   re-check, skip symlinks/FIFOs/special files, byte cap per file + total, count cap,
   UTF-8 decode with replacement, SHA-256 per file, sorted paths, warnings + `incomplete`
   flag. No FIFO can hang a scan; no symlink can read outside the root.
5. **Profile** — languages, frameworks, package files, file/byte counts (`ProjectProfile`).
6. **Dispatch tasks in parallel** (thread pool, `concurrency` default 4):
   - 14 built-in checks, each receiving an immutable `CheckContext` (config + `FileIndex`).
   - Up to 7 external runners, each with `RunnerContext` (snapshot paths, timeout,
     cancellation event).
   - Any runner with `requires_network` is skipped with reason `offline mode` when
     offline. Each task has a per-runner timeout and the scan a global deadline.
7. **Collect outcomes** — every task yields a `ScannerStatus` (`ran`, `missing`,
   `failed`, `timed_out`, `skipped`, `cached`) with reason, duration, finding count and
   `output_truncated`. Checks can return a `CheckResult` with an extra status
   (e.g. the `package-registry` status).
8. **Canonicalize + redact + merge** — every finding is mapped to a canonical rule ID,
   given a stable fingerprint (`fp1`: SHA-256 of canonical rule + normalized path + code
   anchor — line numbers excluded), redacted, and de-duplicated by fingerprint/overlap
   with source priority. Order is deterministic.
9. **Summarize + readiness** — severity counts, confidence count, scanner-state counts,
   `incomplete`; deploy verdict (`READY TO SHIP` / `FIX BEFORE LAUNCH` /
   `DO NOT DEPLOY — CRITICAL LEAKS`) computed from static findings only.
10. **Optional AI review** — only with `--ai`; redacted, bounded, never weakens static
    results; `--ai-dry-run` replays selection without opening a socket.
11. **Final redaction pass** over the whole `ScanReport` (target, profile, statuses,
    findings, reasons, AI status).
12. **Outputs** — terminal summary, HTML/JSON/SARIF/prompt-bundle/Markdown as requested;
    nothing is written unless an output flag is given (except explicit `--out` etc.).
    Exit code per `--fail-on`.

### 3.4 Verify data flow (`vibecheck verify`)

```
baseline.json       ─┐
--against FILE      ─┼─► baseline.py ─► VerifyReport.findings
--git-base REF      ─┘       ▲
                             │  diff.py (read-only git; filters neutralized)
                             │  anticheat.py: suppressions, swallowed exceptions,
                             │                test sabotage, moved secrets
                             ▼
                   classify: FIXED · STILL_OPEN · NEW · CHEATED
                             ▼
                   AntiCheatScorecard + summary + exit code 1 if triggered
```

- Matching: exact fingerprint → canonical rule + path + overlapping line range → unique
  candidate (only when both are unanchored).
- Baseline accepts both the v1 findings array and v2 `ScanReport`/`VerifyReport` JSON.
- `--git-base` scopes the diff/export to the target path, neutralizes git
  `filter.*.clean/smudge/process` drivers and external diff/textconv, and never mutates
  git state.

### 3.5 Config, ignore and caching

- **`vibecheck.toml`** (found only at the target root; parent directories are never
  searched): limits (`max_files`, `max_file_bytes`, `max_total_file_bytes`,
  `max_scanner_output_bytes`, timeouts, concurrency), `[scan]` include/exclude,
  `fail_on`, `disabled_rules`, `[rules.<id>]` enable/severity/confidence overrides,
  trusted packages, cache settings, AI settings.
- **`.vibecheckignore`** — gitignore semantics, plus mandatory excludes applied last.
- **Cache** — OS user cache dir, content-hash keyed (file digests *with multiplicity* +
  digests of relative paths), atomic writes, expiry, corruption tolerant; never inside
  the target; skipped when the scan is incomplete or a check sub-status is non-`RAN`.

### 3.6 Concurrency, cancellation, safety

- Thread pool sized by `concurrency` (default 4); stable result order independent of
  completion order.
- Global scan deadline + per-runner timeout; timed-out child process groups are killed.
- SIGINT sets the shared `cancel_event`, propagates to every runner, kills children,
  joins workers, exits 2.
- Bounded subprocess output (cap + `output_truncated`), sanitized environment, no shell,
  argv only, explicit isolation flags for each scanner
  (`ruff --isolated`, bundled Bandit/Semgrep/Gitleaks configs, ESLint `--no-ignore
  --no-inline-config`, pinned npm registry).
- Scanners receive only the validated snapshot paths; findings pointing outside the
  snapshot are rejected.
- Filesystem guards: no-follow opens, `fstat` re-check, symlink/FIFO/binary/large-file
  skips with warnings, bounded directory traversal.

---

## 4. Feature-by-feature comparison

### 4.1 CLI

| | v1 | v2 |
|---|---|---|
| Commands | `scan`, `doctor` | `scan`, `verify`, `doctor`, `rules list`, `rules explain`, `mcp` |
| `scan` flags | `--out`, `--json` (flag), `--offline`, `--no-ai` | `--offline`, `--fail-on`, `--json PATH`, `--sarif PATH`, `--prompt-bundle [PATH]`, `--out`, `--config`, `--include`, `--exclude`, `--no-cache`, `--workers`, `--runner-timeout`, `--ai`, `--ai-dry-run`, `--ai-max-files` |
| Default write | always writes `vibecheck-report.html` | writes nothing unless an output flag is given |
| `--json -` | n/a | pure JSON on stdout |
| Exit codes | always 0 | 0 / 1 (threshold or anti-cheat) / 2 (usage or operational error) |
| `--no-ai` | accepted no-op | removed (unknown option → exit 2) |

### 4.2 Severity, confidence, categories

| v1 | v2 |
|---|---|
| `critical / high / medium / low / info` | `fix_now / fix_soon / minor` (v1 aliases still coerce on input) |
| `confidence`: high/medium/low | same, plus it is now a first-class filter and summary count |
| no category | `FindingCategory`: `secrets`, `auth`, `supply_chain`, `baas`, `quality` |
| no fingerprint | deterministic `fingerprint` (fp1) + `id` (`vc_<16 hex>`) stable across line shifts |

### 4.3 The built-in checks

v1's nine checks, hardened in v2 (AST/structured parsing, confidence tiers,
positive/negative/adversarial fixtures) — plus five new families:

| # | Check | v1 | v2 |
|---|---|---|---|
| 1 | `undeclared-imports` | regex | AST import scan vs declared manifests (9 formats) |
| 2 | `nonexistent-packages` | `requirements.txt` + `package.json`, PyPI/npm 404 only | **Slopsquatting shield**: 9 manifest/lockfile parsers, offline typosquat (Levenshtein 1–2 vs curated data), online existence + <30-day-old packages, trusted packages, bounded cached HTTP |
| 3 | `placeholders` | regex markers + Python stub bodies | AST (Python) + tokenized JS/TS; confidence tiers |
| 4 | `swallowed-errors` | regex | AST/tokenizer, adversarial lexer for comments/strings |
| 5 | `hardcoded-secrets` | regex assignment | AST/structured, redacted at construction, dotted/subscript targets, placeholder suppression |
| 6 | `orphan-api-routes` | regex frontend call vs decorator route | structured route extraction (Next App/Pages, Express, Fastify, FastAPI, Flask, Django), method-aware, medium confidence |
| 7 | `env-missing-from-example` | regex env read vs `.env.example` | same + structured parsing + redaction |
| 8 | `env-not-ignored` | `.gitignore` substring match | gitignore semantics via the shared ignore matcher |
| 9 | `debug-and-cors` | regex / simple AST | AST + JS tokenizer, confidence tiers |
| 10 | `client-secret-exposure` | — | `NEXT_PUBLIC_*`, `VITE_*`, `REACT_APP_*`, `EXPO_PUBLIC_*`, `NUXT_PUBLIC_*`, `PUBLIC_*` names/values that look like private keys, Supabase `service_role`, server-only SDK secrets in client components |
| 11 | `baas-misconfig` | — | Firebase `firestore.rules`/`storage.rules`/`database.rules.json` open rules; Supabase/Postgres migrations: `CREATE TABLE` without `ENABLE ROW LEVEL SECURITY`, `USING (true)` write policies |
| 12 | `unprotected-routes` | — | mutating routes (`POST/PUT/PATCH/DELETE`) without auth guards; routes calling paid AI/payment APIs (OpenAI/Anthropic/Gemini/Replicate/Stripe) without auth or rate limiting |
| 13 | `auth-and-session-traps` | — | hardcoded admin/mock auth bypasses, JWT `verify_signature=False` / `alg: none`, insecure cookie flags, hardcoded localhost API URLs in frontend |
| 14 | `deploy-config-risks` | — | Dockerfile: root user, secrets in ENV/ARG, `chmod 777`, `:latest`; dangerous glue: `shell=True` with request data, raw SQL formatting, path joins |

### 4.4 External scanners

| Aspect | v1 | v2 |
|---|---|---|
| Invocation | `run_tool()` with fixed 60 s, raw stdout kept | bounded process protocol: sanitized env, argv, process groups, timed kill, output caps, UTF-8 replacement, cancellation |
| Input scope | whole root (could follow ignored files, symlinks, target configs) | validated snapshot paths only; target tool config cannot suppress results (`--isolated`, bundled configs) |
| Status | `ran`/`missing`/`failed`/`skipped` literal strings | `ScannerState` enum + duration + reason + findings count + `output_truncated` |
| `--offline` | only skipped nonexistent-packages; audit tools could still call the network | any network-capable runner is skipped with reason `offline mode`; package registry skipped honestly |
| Failure | silent empty list | explicit status; incomplete scan |

### 4.5 Data model & schema

v1 `Finding` (12 fields) → v2 `Finding` (17 fields):

```
id, fingerprint, tool, rule, canonical_rule_id, title,
severity, confidence, category, file, line, end_line,
snippet, symbol, plain_explanation, what_could_happen, fix_prompt
```

New report types: `ProjectProfile`, `ScannerStatus`, `DeployReadiness`, `ScanSummary`,
`AIScanStatus`, `ScanReport`, `VerifyReport`, `VerifyFinding`, `VerifyEvidence`,
`AntiCheatScorecard`, `RuleMetadata`, `PackageRecord`, `PackageCheckReport`.

JSON output is a versioned `schema_version: "2.0"` document; `finding_from_dict`,
`scan_report_from_dict`, `verify_report_from_dict` and `coerce_legacy_finding` provide
round-trip and v1 compatibility. JSON schemas live in `src/vibecheck/schemas/`.

### 4.6 Secret handling

| v1 | v2 |
|---|---|
| `mask_secret()` used by some checks; `mask_quoted_secrets()` for Bandit messages | `redaction.py` with `mask_secret`, `redact_text`, `redact_finding`, `redact_findings`, `redact_payload`, `redact_scan_report`, `redact_verify_report`, `redacted_keys`, `is_sensitive_key` |
| fingers could still hash raw secret snippets | fingerprint/id recomputed after redaction so identity never derives from raw secret material |
| TTY/HTML could receive raw-ish text from scanner stderr | every surface (HTML, JSON, SARIF, prompt bundle, MCP, AI prompt, terminal, CLI errors, filenames/paths) passes through the redactor; printer has a final redaction pass |
| short values fully starred; fixed 4+stars+4 | fixed-width mask (e.g. `AKIA************B3VC`), idempotent |

### 4.7 Deduplication

| v1 | v2 |
|---|---|
| `(file, line, family)` only; only secrets & swallowed-errors; dropped same-line findings | canonical taxonomy + `fp1` fingerprint (rule + normalized path + code anchor); overlap-based fallback for anchorless findings; source-priority tie-break; deterministic sort; retains provenance |
| could lose distinct findings on one line | same-line distinct rules preserved |

### 4.8 Verification & anti-cheat (new)

`vibecheck verify PATH --against baseline.json` (or `--git-base REF`):

- Classifies every finding as `FIXED`, `STILL_OPEN`, `NEW`, `CHEATED`.
- **Anti-cheat detectors**:
  1. newly added suppressions (`# noqa`, `# nosec`, `# type: ignore`, `eslint-disable`,
     `@ts-ignore`, `@ts-expect-error`, `semgrep-ignore`, `gitleaks:allow`);
  2. newly swallowed exceptions (`except: pass`, empty `catch {}`);
  3. test sabotage (deleted tests, skip markers, removed assertions);
  4. secret shell game (secret removed from one file, re-added elsewhere or in a
     `NEXT_PUBLIC_*`/client variable).
- Verification runs on the diff with a language-aware lexer (multiline strings/block
  comments don't fool it), read-only git access with filter drivers neutralized.
- Outputs an `AntiCheatScorecard`; anti-cheat triggers exit code 1 even with
  `--fail-on none`.

### 4.9 AI layer (new, opt-in)

- `--ai` only; provider-agnostic OpenAI-compatible client configured by
  `VIBECHECK_AI_BASE_URL`, `VIBECHECK_AI_API_KEY`, `VIBECHECK_AI_MODEL`.
- Scope: cross-file architectural flaws (IDOR, missing webhook signature verification,
  auth/billing state transitions, framework-aware remediation).
- `--ai-dry-run` shows exactly which redacted files/snippets/token estimates would be
  sent (zero network); `--ai-max-files` caps selection.
- Universal redaction before prompt construction; all prompt content is fenced as
  untrusted data; model output is schema-validated with graceful fallback; AI findings
  are merged but never weaken static findings or readiness.
- `--ai --offline` is a usage error.

### 4.10 MCP server (new)

- `vibecheck mcp` — stdio JSON-RPC 2.0, zero stdout pollution, strict framing
  (message cap, strict JSON, valid ids), protocol `2025-06-18`.
- Five tools:
  - `vibecheck_scan(path, offline=True, fail_on="fix_now")`
  - `vibecheck_verify(path, baseline_json, git_base=None)`
  - `vibecheck_explain_rule(rule_id)`
  - `vibecheck_check_packages(path, offline=False)`
  - `vibecheck_deploy_readiness(path)`
- Each returns the structured, redacted report.

### 4.11 Exports & CI

| Output | v1 | v2 |
|---|---|---|
| HTML | static cards, inline CSS/JS, Copy fix prompt | interactive: readiness banner, severity/confidence/category filters, search, Priority vs Grouped-by-File, Copy All Fix-Now Prompt + per-card copy, anti-cheat panel, dark/light toggle, CSP, `html.escape` + JSON escaping |
| JSON | `findings.json` (12-field array) | full `ScanReport`/`VerifyReport` schema 2.0 (summary, profile, statuses, readiness, AI status) |
| Terminal | 3 counts + scanner table | readiness, bucket counts, incomplete reasons, top findings and paths |
| SARIF | — | SARIF 2.1.0 (rules, levels, locations, evidence, redacted) |
| Prompt bundle | — | token-efficient, file-grouped, dependency-ordered Markdown with fenced untrusted data + anti-cheat instructions |
| Markdown | — | PR-summary renderer with escaping |
| CI | — | `action.yml` + example workflow (scan PR, upload SARIF, comment) |

### 4.12 Doctor

v1: printed installed/missing for 7 binaries.
v2: installed vs missing, versions, exact OS-specific install commands, which built-in
rules cover each gap, configured limits, offline flag, `--json` (schema 2.0).

### 4.13 Distribution

- `pyproject.toml` extras (`dev`, `ai`/`mcp` empty because stdlib), `uvx vibecheck`,
  `pipx install vibecheck`.
- Multi-stage `Dockerfile` bundling Python + Node + all 7 scanners, non-root user,
  pinned checksums; verified in the review.
- README quickstart (uvx/Docker/CLI/MCP/GitHub Action), architecture docs, CHANGELOG.

---

## 5. Output comparison in detail

### 5.1 v1 HTML report

- Top: three counts (`Fix now`, `Fix soon`, `Minor`) in plain words.
- Checks table (name, status, reason).
- One card per finding: where, what, what could happen, Copy fix prompt.
- Glossary + limitations footer.
- Dark mode only via `prefers-color-scheme`.
- Fields shown: title, severity bucket, location, explanation, impact, prompt.

### 5.2 v2 HTML report

- **Deploy Readiness banner**: `READY TO SHIP` / `FIX BEFORE LAUNCH` /
  `DO NOT DEPLOY — CRITICAL LEAKS` with concrete reasons (counts, leaked secrets,
  incomplete coverage).
- **Likely filters**: severity pills, confidence pills, category (Secrets, Auth, Supply
  Chain, BaaS, Quality), free-text search.
- **Views**: Priority (severity-sorted) ↔ Grouped-by-File.
- **Bulk action**: Copy All Fix-Now Prompt; per-card Copy fix prompt.
- **Verify mode**: anti-cheat scorecard, status chips (FIXED/STILL_OPEN/NEW/CHEATED),
  evidence section.
- **Theme**: explicit dark/light toggle persisted in the page.
- **Safety**: strict XSS escaping for filenames/snippets/titles; embedded JSON escapes
  `<`, U+2028/U+2029; CSP `default-src 'none'`; no external CDN/fonts/network.
- Self-contained single file; zero external references (verified by tests).

### 5.3 Terminal output

v1:

```
Fix now: 3 | Fix soon: 4 | Minor: 2
ruff: ran | bandit: ran | ...
Report written to /path/vibecheck-report.html
```

v2:

```
DO NOT DEPLOY — CRITICAL LEAKS
12 finding(s): 3 fix-now, 6 fix-soon, 3 minor
The scan is incomplete; see scanner statuses.
```

…and with normal scanners, a table/list including statuses + reasons. `--json -`/
`--sarif -` are pure machine output (terminal noise redirected).

### 5.4 JSON (v2 example)

```json
{
  "schema_version": "2.0",
  "generated_at": "2026-12-27T00:59:53Z",
  "target": "samples/insecure_app",
  "profile": {"root": ".", "languages": ["python"], "frameworks": [],
              "package_files": [], "is_git_repo": false, "file_count": 1,
              "total_bytes": 401, "warnings": []},
  "findings": [
    {"id": "vc_aa0b56cab3bf061c", "fingerprint": "aa0b56…",
     "tool": "vibecheck", "rule": "hardcoded-secret",
     "canonical_rule_id": "vibecheck.secrets.hardcoded",
     "title": "A password is written into the code",
     "severity": "fix_now", "confidence": "high", "category": "secrets",
     "file": "app.py", "line": 7, "snippet": "pa*******123", …}
  ],
  "scanner_statuses": [{"name": "ruff", "kind": "external", "status": "ran", …}],
  "readiness": {"state": "DO NOT DEPLOY — CRITICAL LEAKS", "reasons": ["…"]},
  "summary": {"total": 5, "fix_now": 1, "fix_soon": 2, "minor": 2, "incomplete": false},
  "ai": {"requested": false, "status": "disabled", …}
}
```

(v1's JSON was a flat array of the 12-field finding objects.)

### 5.5 SARIF 2.1.0

```json
{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
  "runs": [{
    "tool": {"driver": {"name": "vibecheck", "version": "2.0.0",
                        "rules": [{"id": "vibecheck.auth.open-cors", ...}]}},
    "results": [{"ruleId": "vibecheck.auth.open-cors", "level": "warning",
                 "message": {"text": "..."}, "locations": [...]}]
  }]
}
```

- Rule metadata generated from the canonical rule catalogue.
- Levels map from severity.
- All text redacted; findings carry partial fingerprints in `partialFingerprints`.

### 5.6 Prompt bundle (new)

`--prompt-bundle [path]` writes Markdown:

- Header: warning that fenced blocks are untrusted data.
- "Rules for the coding agent": don't suppress, don't skip tests, re-run verify, etc.
- Metadata block.
- Findings grouped by file, dependency-ordered (config/backend first, then frontend).
- `fix_now` then `fix_soon`; each with rule, title, target, lines, impact, fix prompt, and
  a fenced snippet.
- All dynamic text inside generated fences.

### 5.7 MCP

`vibecheck mcp` exposes the 5 tools; responses are structured JSON (schema 2.0) with
`isError` + redacted content; the server speaks JSON-RPC 2.0 and handles malformed
frames without crashing.

---

## 6. Online vs offline behavior

| | v1 `--offline` | v2 `--offline` |
|---|---|---|
| Package existence check | skipped entirely | check still runs using bundled typosquat data (no network); `package-registry` status `skipped` (offline) |
| pip-audit / npm audit | could still run (network) | skipped with reason `offline mode` |
| Any other network | none | none (AI refuses `--ai --offline`; `--ai-dry-run` allowed and never opens a socket) |

Without `--offline`, v2 may query PyPI/npm for existence/age and run `pip-audit`/`npm
audit`; every lookup is bounded, cached and reported. Partial failure is reported as
`failed` with a reason (never silently "clean").

---

## 7. Compatibility and breaking changes (v1 → v2)

1. **`--no-ai` is gone** — replaced by `--ai` / `--ai-dry-run`.
2. **`--json` takes a path** (`--json out.json`, `--json -`), no longer a boolean that
   writes `findings.json`.
3. **Reports are no longer written implicitly** — you must pass `--out`.
4. **`--out` no longer refuses inside-target paths** (explicit opt-in allowed); v1 always
   refused.
5. **Severity values changed** — `critical/high` → `fix_now`, `medium` → `fix_soon`,
   `low/info` → `minor`. v1 JSON is accepted by `coerce_legacy_finding`.
6. **JSON schema: 2.0 object (not a bare array)** with `schema_version`.
7. **Exit codes** are now meaningful (0/1/2) — scripts that assumed possible-exit no
   longer have that.
8. **`Finding` gained 5 fields** (`fingerprint`, `canonical_rule_id`, `category`,
   `end_line`, `symbol`).
9. **Python API** changed: `run_checks`, runners and `dedupe_secrets` now return/accept
   v2 types; `dedupe_secrets` remains as a deprecated wrapper.
10. **New commands and outputs** are additive (verify, rules, mcp, sarif, prompt bundle).

---

## 8. Quality process & evidence for v2

The v2 work was run as a Superpowers-orchestrated program:

- Wave 0: codebase audit (`docs/plans/v1-audit.md`), architecture
  (`docs/plans/v2-architecture.md`), 44-task implementation plan
  (`docs/plans/v2-implementation-plan.md`).
- Wave 1: core engine (models, config, ignore, filesystem, redaction, merge, engine,
  cache, runners, checks base, CLI, migration of 63 legacy tests) — independent
  two-stage review, 15 findings fixed, re-review passed.
- Wave 2: five parallel streams (checks/slopsquatting; verify/anti-cheat; MCP/exports/CI;
  AI; report/doctor/packaging/docs), each reviewed and iterated to green.
- Wave 3: integration (8 seam fixes), red-team (5 real vulnerabilities found and fixed),
  independent final two-stage review (3 important + 2 minor found; all fixed; release
  sign-off).

Evidence at release:

- `python3 -m pytest tests -v` → **697 passed, 1 skipped** (Docker smoke opt-in).
- `ruff check src tests` → clean.
- `vibecheck doctor` → 8/8 scanners, 34 built-in rules, schema 2.0.
- All 5 sample projects scanned with JSON/SARIF/prompt bundle/HTML → valid, zero raw
  secret leaks.
- Verify demo → FIXED + CHEATED detected; MCP smoke → 5 tools, schema 2.0.
- Dogfood `scan . --offline` → 0 fix-now, 0 leaked secrets, 36 findings (22 fix-soon,
  14 minor); `incomplete` was truthfully reported because network scanners were skipped
  offline.
- Red-team covered XSS, prompt injection, symlink escape, FIFO, non-UTF8, oversized
  files, secret-shaped filenames, malformed manifests, git filter drivers.

---

## 9. Real-world trial & remaining limits

A test scan of a real React/Vite/TypeScript repo (PrepTracker, 1,162 files) produced 297
findings (100 fix-now, 142 fix-soon, 55 minor) with 50 real `npm audit` vulnerabilities
(43 fix-now), 22 swallowed errors and hardcoded values. It also exposed three noise
sources worth a follow-up:

- **Build artifacts are not auto-skipped**: `.vercel/output/` (115 findings). It should
  join `dist/`, `build/`, `.next/` in the built-in excludes.
- **Bundled ESLint lacks a TypeScript parser and browser globals**: 104 `parse-error` +
  44 `no-undef` for `.ts/.tsx` files and `self`/`caches`/`URL` etc.
- **Typosquat false positives** for transitive deps (`jiti` vs `vite`, `jsesc` vs `jest`);
  typosquat comparison should be limited to direct dependencies and use a broader
  allow-list.

Other known limits: redaction is pattern-based (novel token formats without a provider
prefix or sensitive key name may not be caught); prompt fences reduce but cannot
eliminate prompt-injection risk; AI cannot be run offline (by design).

---

## 10. Appendix — quick reference

### CLI cheat-sheet

```bash
# scan with all outputs
vibecheck scan . --offline --fail-on fix_now \
  --out report.html --json scan.json --sarif scan.sarif --prompt-bundle fixes.md

# verify a fix (or a PR) against a baseline / git ref
vibecheck verify . --against previous.json --fail-on fix_now
vibecheck verify . --git-base origin/main

# environment
vibecheck doctor --json
vibecheck rules list --category secrets
vibecheck rules explain vibecheck.secrets.hardcoded
vibecheck mcp
```

### Exit codes

| Code | Meaning |
|---|---|
| 0 | success: no finding at/above `--fail-on`, no anti-cheat trigger |
| 1 | severity threshold met **or** anti-cheat triggered |
| 2 | usage error / operational error (bad config, invalid option, crash) |

### MCP tools

| Tool | Purpose |
|---|---|
| `vibecheck_scan(path, offline=True, fail_on="fix_now")` | run a scan |
| `vibecheck_verify(path, baseline_json, git_base=None)` | verification / anti-cheat |
| `vibecheck_explain_rule(rule_id)` | rule explanation |
| `vibecheck_check_packages(path, offline=False)` | manifest/slopsquat check |
| `vibecheck_deploy_readiness(path)` | readiness verdict |

### Canonical rule categories (41 rules: 34 built-in + 7 external)

`quality` 23 · `auth` 7 · `secrets` 5 · `baas` 3 · `supply_chain` 3
