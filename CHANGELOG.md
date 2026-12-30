# Changelog

All notable changes to VibeCheck are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses semantic
versioning.

## [Unreleased]

### Added

- `tour --to FILE` finds the shortest route from a detected entry point when
  `--start` is omitted. Explicit starting files still take priority.
- `tour --start` and `--to` accept unique filenames and trailing paths. Ambiguous
  names show matching files, and `./` requests an exact project-relative path.
- `tour --start FILE --reverse` traces files that depend on `FILE`, including
  the line in each importer. Combine with `--to` for a shortest reverse path.
- `tour --start FILE --to FILE` finds the shortest local import path and shows
  the source line for each hop in the terminal and JSON.
- `vibecheck tour` prints a ranked, offline reading guide. Use `--start FILE` to
  follow local imports, `--limit` to choose the length, or `--json` for scripts.

### Performance

- `tour` and `map` reuse Python analysis within each file when building the
  architecture graph. This cuts repeated parsing without keeping syntax trees
  for the entire project in memory.

### Fixed

- The reading guide prioritizes likely functions and classes over constants,
  preserving `main` as the preferred Python entry point.
- Touring VibeCheck itself no longer reports a partial index because of the
  three PNG screenshots in its README.
- Installation examples and package links now point to `xerxes0001/vibecheck`.

## [2.2.1] - 2026-12-28

### Fixed

- Brief failure-mode questions now use real `EXTERNAL_SERVICE` nodes instead of scanner
  finding titles, and small or virtual clusters receive application-level tradeoff
  questions instead of meaningless deployment splits.
- Question synthesis deduplicates subject/topic pairs, distinguishes module files from
  route nodes, traces upstream browser clients through backend routes to external services,
  merges consecutive environment reads, and removes self-file reading-tour targets.
- Security questions route by finding category (secrets, auth/BaaS, supply chain), while
  quality and reliability findings move to failure-mode or operations prompts.
- Ruff `S110` merges with canonical swallowed-error findings at `fix_soon`; Bandit `B113`
  and the reliability outbound-timeout lens share one canonical gap.
- Readiness and environment questions cite the operational files behind their findings,
  including `.gitignore`, source files, manifests, and `.env.example`.
- Mermaid labels preserve a single structural `<br/>`, avoid duplicated filename labels,
  use clean external-call verbs, and render without HTML-escaping the structural tag in
  Markdown or HTML briefs. Browser scripts under `static/`/`public/` or using DOM/fetch
  APIs are classified as `Layer.CLIENT`.

## [2.2.0] - 2026-12-27

### Added

- `vibecheck brief PATH` — an offline, read-only engineering study brief built from the
  existing `RepoGraph` 2.1, `ScanReport`, and production lens results. Flags:
  `--mode overview|interview|review`, `--out`, `--html`, `--open`, `--markdown`, `--json`,
  `--lens`, `--max-questions`, `--ai`, `--ai-dry-run`, `--ai-max-files`, `--interactive`,
  `--offline`, `--config`, and `--no-cache`. Only one of `--json -` or `--markdown -` may
  use stdout; no file is written without an explicit output option.
- Self-contained 4-tab HTML study deck (`report/brief_html.py`): 30-second pitch and flow
  cards, guided reading-tour checklist with `localStorage` progress, topic/difficulty/source
  filterable flashcards with reveal and self-rating, and production posture with honest gaps
  and a copyable fix prompt. Shared CSP/theme/escaping/clipboard assets, strict
  `default-src 'none'`, WCAG contrast, and responsive layout at 1440px and 390px.
- Portable Markdown study guide (`export/brief_markdown.py`) with a Mermaid sketch, reading
  checklist, fixed `<details>` / `<summary>` Q&A blocks, posture table, and AI labels.
- Opt-in AI interview coach (`--ai`, `--ai-dry-run`, `--ai-max-files`) with redacted,
  grounded file/route/symbol validation and graceful deterministic fallback on provider
  failures. `--ai --offline` without `--ai-dry-run` is a usage error.
- TTY-only interactive drill (`--interactive`) with per-question reveal, self-rating, and a
  session readiness scorecard.
- Eighth MCP tool `vibecheck_brief` — strict schema, redacted `BriefReport` 2.2, offline by
  default, and a deterministic 32,000-character response budget that marks trimmed responses
  `incomplete=true`.
- `docs/brief.md`, an updated `docs/mcp.md`, `README.md`, and a sanitized
  `docs/demo/messy-app-brief.html` generated from the bundled sample.

### Changed

- Version bumped to `2.2.0`.
- `BriefReport` schema 2.2 (`schemas/brief-2.2.schema.json`) captures overview, flows,
  reading tour, posture, grounded study questions, Mermaid, excluded references, warnings,
  and AI status.
- All brief JSON, Markdown, HTML, MCP, and AI payloads pass through the universal redactor;
  environment values are never stored and target paths stay basename-redacted.

## [2.1.0] - 2026-12-27

### Added

- `vibecheck map PATH` — a deterministic `RepoGraph` 2.1 visual architecture explorer with
  `--out`, `--html`, `--open`, `--json`, `--mermaid`, `--detail auto|clustered|full`,
  `--lens`, `--offline`, `--config`, and `--no-cache`. Pure JSON/Mermaid can go to stdout
  with `-`; nothing is written without an explicit output flag.
- Interactive self-contained HTML map (`report/map_html.py`): SVG swimlanes, clustered and
  full detail views, risk heatmap, flow tracing, reading order, scorecards, search filters,
  node inspector, copyable fix prompts, WCAG contrast, and strict CSP/escaping with
  250-node / 60-cluster / 600-edge / 24-flow caps.
- Sanitized Mermaid export (`export/mermaid.py`): `flowchart LR` with fixed layer
  subgraphs, sequential node IDs, capped labels, and injection-safe escaping.
- Four opt-in Production Lenses (`reliability`, `boundaries`, `architecture`, `ops`) with
  12 canonical `vibecheck.lens.<lens>.<rule>` rules and per-lens scorecards. Use
  `--lens` on `map` (default `all`) or `scan` (default none).
- MCP graph tools `vibecheck_map` (budgeted RepoGraph summary with `max_nodes` and 32k
  character budget) and `vibecheck_trace_flow` (focused upstream/downstream neighborhood).
- `docs/map.md`, updated `docs/mcp.md` and `README.md`, and a sanitized
  `docs/demo/messy-app-map.html` generated from a relative fixture.
- Shared extractors under `graph/extractors/` feed both existing checks and the new
  RepoGraph, avoiding duplicate parsers.

### Changed

- `vibecheck scan` accepts repeatable, comma-separated `--lens`; invalid lens names exit 2
  before any scan.
- Version bumped to `2.1.0`.
- All graph, map, Mermaid, lens, and MCP output passes through the universal redactor;
  repository targets remain strictly read-only.

## [2.0.1] - 2026-12-27

### Fixed

- Bundled ESLint now parses `.ts`, `.tsx`, `.mts`, `.cts` and `.jsx` correctly:
  dotfiles resolve `@typescript-eslint/parser` from the eslint installation prefix (or
  `VIBECHECK_TS_ESLINT_PARSER`), and skip TypeScript files with an explicit reason
  instead of emitting `parse-error` findings when no parser is installed.
- Expanded the ESLint global set (browser, service worker, Node, ES2024, DOM and test
  runner globals) so standard code no longer produces `no-undef` false positives.
- Build/cache/deploy artifact directories are excluded by default (`.vercel`, `.netlify`,
  `.output`, `.nuxt`, `.svelte-kit`, `.turbo`, `.parcel-cache`, `.vite`, `.expo`,
  `.wrangler`, `.astro`, `.cache`, coverage, `out`, `storybook-static`, `*.egg-info`) and
  minified/bundled files (`*.min.js`, `*.chunk.js`, `*.map`, …) are skipped.
- Typosquat detection runs only against direct dependencies; lockfile transitive packages
  are kept for advisory checks. The allow-list was expanded and short names now use a
  stricter distance rule.
- MCP `vibecheck_scan` / `vibecheck_verify` now budget responses with `limit`, `offset`,
  `min_severity`, `summary_only` and accurate pagination metadata while keeping summary
  and readiness over all findings.
- `vibecheck scan`/`verify` gained `--html` (writes an interactive report to a temp path
  outside the target and prints it) and `--open`; interactive TTY runs print a one-line
  hint for opening the report or exporting a fix bundle.
- Context-manager cleanup and `contextlib.suppress` replace deliberate swallowed
  exceptions; placeholder checks no longer flag Protocol/abstract/Click callbacks.
- Docker image: Gitleaks 8.30.1, bundled TypeScript parser, non-root smoke test.
- AI client hardened against fenced/preambled JSON, malformed model output, rate limits,
  transient HTTP failures, timeouts and unreachable endpoints.
- Shared JS/TS lexer module (`checks/_js_lexer.py`); duplicated lexers consolidated.
- Dogfood self-scan: 0 fix-now, 0 fix-soon findings.

## [2.0.0] - 2026-12-26

### Added

- Deploy readiness gate with three verdicts (`READY TO SHIP`, `FIX BEFORE LAUNCH`,
  `DO NOT DEPLOY — CRITICAL LEAKS`) and concrete reasons.
- Separate severity (`fix_now`, `fix_soon`, `minor`), confidence, and category fields on
  every finding.
- Stable finding fingerprints and short IDs that survive line shifts and reformatting.
- Anti-cheat verification (`vibecheck verify`) that classifies baseline findings as `FIXED`,
  `STILL_OPEN`, `NEW`, or `CHEATED` and detects suppressions, swallowed exceptions, test
  sabotage, and moved secrets.
- Built-in check families for supply chain, secrets, BaaS, auth/session, deploy config,
  injection sinks, and env hygiene that work without external binaries.
- `vibecheck doctor` with installed/missing scanner inventory, bounded version probes,
  OS-specific install commands, built-in fallback rule IDs, and configured limits.
- `vibecheck doctor --json` and `vibecheck rules list|explain --json`.
- Canonical JSON output (`schema_version: "2.0"`), SARIF 2.1.0 export, and a
  dependency-ordered prompt bundle.
- Newline-delimited JSON-RPC MCP server (`vibecheck mcp`) with five tools.
- Optional AI review layer (`--ai`, `--ai-dry-run`, `--ai-max-files`) with three
  environment variables: `VIBECHECK_AI_BASE_URL`, `VIBECHECK_AI_API_KEY`,
  `VIBECHECK_AI_MODEL`.
- Rebuilt single-file interactive HTML report: readiness banner, severity/confidence/category
  filter pills, search, priority vs grouped-by-file view, copy-all and per-card copy
  buttons, dark/light theme toggle, anti-cheat scorecard, inline CSS/JS, and a strict
  Content-Security-Policy.
- Multi-stage Docker image bundling Python 3.11, Node 20, and all seven external scanners
  (Ruff, Bandit, pip-audit, Semgrep, Gitleaks, ESLint, npm audit), running as a non-root
  user. Gitleaks downloads are checksum-verified, Semgrep is isolated in its own virtualenv
  to avoid a Rich version conflict, and `pip check` runs in every build.
- `uvx`/`pipx` packaging with `dev`, `ai`, and `mcp` optional dependency groups.
- GitHub Action and CI documentation.
- Terminal renderer that disables Rich markup and strips terminal control sequences.

### Changed

- `merge.py` now deduplicates by canonical rule ID and content fingerprint instead of
  brittle line-number-only matching.
- Scanner adapters report honest `ran`/`missing`/`failed`/`skipped`/`timed_out`/`cached`
  states; incomplete scans are never presented as clean.
- JSON, SARIF, prompt bundles, HTML, terminal output, MCP, and AI payloads are all
  projections of the same redacted report model.
- `vibecheck scan` no longer writes any file unless an explicit output option is passed.
- HTML is rendered from typed models with strict HTML escaping; no string-concatenated
  report assembly remains.
- Secret masking is consistent across native checks and external scanner output.

### Removed

- The dead `--no-ai` no-op flag. AI review is an explicit `--ai` opt-in.
- Line-number-only dedupe.
- Flat severity outputs.
- Brittle regex-only parsing where structured parsing is available.
- Dependency on external binaries for core safety coverage.

### Fixed

- Finding identity no longer changes when code moves down a file.
- Missing external scanners now report explicit fallback coverage instead of looking like a
  clean result.
- Raw secret values no longer appear in HTML, JSON, SARIF, prompt bundles, terminal logs,
  MCP responses, or outbound AI payloads.
- Hostile filenames, snippets, and scanner messages containing `<script>` or control bytes
  stay inert in reports.

### Compatibility

- Legacy v1 severities are accepted when reading baselines and coerced to the v2 model.
- A v1 top-level findings array is still accepted by `verify --against`.
- The canonical JSON schema is now `schema_version: "2.0"` and emits every declared field.

## [1.0.0]

- Initial public release: CLI scan, seven external scanner adapters, built-in checks, and a
  self-contained HTML report.
