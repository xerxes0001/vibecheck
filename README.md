# VibeCheck v2.2.1

**Find your way around a codebase, review changes, and decide what to fix before you ship.**

[Quickstart](#30-second-quickstart) · [Reading tour](#vibecheck-tour-path) · [Architecture map](docs/map.md) · [Study brief](docs/brief.md) · [MCP](docs/mcp.md) · [CI](docs/ci.md)

New to a repo? Run `vibecheck tour` in its root. Get five files to read, the symbols
to look for, and the reasons they matter. It runs locally with no account or API key.

Point it at a folder and it tells you, in plain English, what is risky, what could happen
in real life, and what to paste back into your assistant to fix it. It is local and
read-only: it never imports or executes your code, never installs your dependencies, and
never writes a file unless you pass an explicit output option. The deterministic core
works offline with only Python 3.11, Click and Rich.

Upstream demos: [**Interactive sample report**](https://maxwithu19.github.io/vibecheck/demo/messy-app-report.html)
· [**Architecture map demo**](https://maxwithu19.github.io/vibecheck/demo/messy-app-map.html)
· [**Study brief demo**](https://maxwithu19.github.io/vibecheck/demo/messy-app-brief.html)

| Findings report | Architecture map | Interview study brief |
|---|---|---|
| ![Findings report](docs/assets/demo-report.png) | ![Architecture map](docs/assets/demo-map.png) | ![Study brief](docs/assets/demo-brief.png) |

## 30-second quickstart

```bash
# Python 3.11+ and Git. Install once, then run inside your project.
pipx install git+https://github.com/xerxes0001/vibecheck
vibecheck tour
vibecheck doctor --compact
```

Other ways to explore a project:

```bash
vibecheck scan . --offline --out vibecheck-report.html
vibecheck map . --offline --out vibecheck-map.html   # interactive architecture map
vibecheck brief . --offline --html --open            # study deck + interview questions
vibecheck mcp            # stdio MCP server for Claude Code, Cursor, OpenCode, Windsurf

# Docker: build locally from a checkout of this repository
docker build -t vibecheck .
docker run --rm -v "$PWD":/work vibecheck scan /work --offline --out /work/report.html
```

`--json`, `--sarif` and `--prompt-bundle` give CI, code-scanning and AI-agent outputs;
`--offline` guarantees zero outbound requests and `vibecheck verify` proves an AI agent
fixed findings instead of hiding them.

## What VibeCheck catches that ordinary linters miss

| Signal | What it catches |
|---|---|
| **Secrets** | Hardcoded credentials, client-exposed `NEXT_PUBLIC_*`/`VITE_*` env vars, Supabase `service_role` keys, leaked AWS/Stripe/OpenAI keys (always redacted) |
| **Slopsquatting** | Nonexistent/hallucinated packages, packages registered in the last 30 days, typosquatted *direct* dependencies — across npm, PyPI and 9 manifest/lock formats, offline too |
| **BaaS & database** | Firebase `allow read, write: if true`; Supabase/Postgres tables missing Row Level Security |
| **Wallet-draining routes** | Unauthenticated AI/payment API routes (OpenAI, Anthropic, Gemini, Replicate, Stripe) and mutating endpoints with no auth or rate limit |
| **Auth & sessions** | Auth bypasses, JWT `alg:none`/`verify_signature=False`, insecure cookie flags, `localhost` API URLs shipped to the frontend |
| **Deploy & agent glue** | Dockerfile root users, secrets in `ENV`/`ARG`, `:latest`; `shell=True` with request data, raw SQL formatting, path joins |
| **AI anti-cheat (`verify`)** | A coding agent "fixing" findings with `# noqa` / `eslint-disable`, `except Exception: pass`, skipped tests or a secret moved to another file is caught and scored as `CHEATED` |

Then it adds 7 external scanners when available (Ruff, Bandit, pip-audit, Semgrep,
Gitleaks, ESLint, npm audit) — with built-in fallbacks so the core never depends on them.

## What VibeCheck tells you

- **Deploy readiness banner** — `READY TO SHIP`, `FIX BEFORE LAUNCH`, or
  `DO NOT DEPLOY — CRITICAL LEAKS`, with the concrete reasons behind the verdict.
- **Plain-English findings** — where the problem is, what is wrong, what could happen, and a
  ready-to-paste fix prompt.
- **Honest coverage** — a missing, skipped, or timed-out scanner is named, along with the
  built-in rules that still cover part of the gap. An incomplete scan is never presented as
  clean.
- **Stable identity** — every finding has a canonical rule ID and a content fingerprint that
  survives line shifts and reformatting.
- **No leaked secrets** — credentials are masked consistently everywhere, including scanner
  quotes and AI payloads.
- **Verification** — `vibecheck verify` classifies every baseline finding as `FIXED`,
  `STILL_OPEN`, `NEW`, or `CHEATED` and flags suppressions, swallowed exceptions, test
  sabotage, and moved secrets.

## Commands

### `vibecheck tour [PATH]`

```bash
vibecheck tour . --limit 3
# From this repository's root, follow the CLI into the modules it imports:
vibecheck tour --start src/vibecheck/cli.py --limit 8
# Know the destination but not where to begin? Find the nearest entry point:
vibecheck tour --to graph/hotspots.py
# How does the package launcher reach the tour command?
vibecheck tour --start src/vibecheck/__main__.py --to src/vibecheck/cli_tour.py
# Before editing the tour command, find the files that depend on it:
vibecheck tour --start cli_tour.py --reverse
vibecheck tour . --json > /tmp/reading-guide.json
```

The default tour ranks source files by their role and connections. Symbol hints
favor public function and class names over constants, using naming conventions.
For `--start` and `--to`, exact project-relative paths take priority. You can also
use a unique filename or trailing path such as `graph/hotspots.py`. If several
files match, the CLI lists up to five candidates. Prefix a path with `./` to
require an exact match from the project root.

With `--start FILE`, direct imports come first, then their dependencies. Each
file appears once, even in a cycle. The tour uses the local architecture index.
It follows imports, not runtime calls. Dynamic or unresolved imports may be absent.

Use `--to FILE` on its own to find the shortest import path from any detected
entry point. For example, `vibecheck tour --to cli_tour.py` starts at `cli.py`.
To trace the longer route from the package launcher, specify `--start` as well:
`__main__.py` → `cli.py` → `cli_tour.py`. Each hop points to the import line in
the preceding file. Ties use alphabetical file order. If no detected entry point
reaches the destination, use `--start` to choose another starting file.

Use `--reverse` with `--start` to find direct importers first, then their importers.
For example, `cli.py` imports `cli_tour.py`, and `__main__.py` imports `cli.py`.
Add `--to FILE` to see only the shortest route back to a particular importer.
In reverse JSON, `imports` names the dependency and `import_line` refers to the
current step's `file`. The starting step has no import line.

`--limit 1..50` defaults to 5 for ordinary tours. With `--to`, the whole path is
shown by default; an explicit limit that would cut it short produces an error.
Use `--config PATH` for a custom configuration. JSON includes `steps`, `incomplete`,
and `warnings`; each step includes `imported_by` and `import_line` when available.

### `vibecheck scan PATH`

Scans a project and prints a terminal summary.

```text
vibecheck scan PATH
  --offline                         flag, default false; guarantees zero outbound requests
  --fail-on [fix_now|fix_soon|minor|none]
                                    exit 1 when a finding meets this threshold
  --json PATH                       write scan JSON; "-" is stdout
  --sarif PATH                      write SARIF 2.1.0; "-" is stdout
  --prompt-bundle [PATH]            write a prompt bundle (default ./vibecheck-prompt.md)
  --out PATH                        write the interactive single-file HTML report
  --config PATH                     explicit TOML configuration file
  --include PATTERN                 repeatable; replaces the configured include list
  --exclude PATTERN                 repeatable; appends exclusions
  --lens NAME[,NAME...]             repeatable; run production lenses (default: none)
  --no-cache                        disable the content-hash cache
  --workers INTEGER                 worker count; 0 uses the configured value
  --runner-timeout FLOAT            per-runner timeout in seconds; 0 uses the configured value
  --ai                              enable the optional AI review layer
  --ai-dry-run                      show what AI review would send without a network call
  --ai-max-files INTEGER            maximum files considered by AI review
```

### `vibecheck map PATH`

Builds the deterministic `RepoGraph` 2.1 and renders it as JSON, Mermaid, or a
self-contained interactive HTML explorer. Read-only and offline by default; writes
nothing without an explicit output flag.

```text
vibecheck map PATH
  --out PATH                        write the interactive single-file HTML map
  --html                            write the HTML map to a temp path outside the target
  --open                            open the map in a browser (TTY only; implies --html)
  --json PATH                       write RepoGraph 2.1 JSON; "-" is stdout
  --mermaid PATH                    write a Mermaid flowchart; "-" is stdout
  --mermaid-max-nodes N             show up to N individual nodes, overriding --detail for Mermaid
  --detail auto|clustered|full      HTML and Mermaid detail level (default: auto)
  --lens NAME[,NAME...]             repeatable; default: all
  --offline                         guarantee zero outbound requests
  --config PATH                     explicit TOML configuration file
  --no-cache                        disable the content-hash cache
```

See [docs/map.md](docs/map.md) for the full map, Mermaid, lens, and HTML contract.

### `vibecheck brief PATH`

Builds a deterministic study brief from the `RepoGraph`, scan findings, and production
lenses: an elevator pitch, request flows, guided reading tour, grounded interview
questions, production posture, and an optional Mermaid sketch. Offline by default in
practice and strictly read-only; nothing is written without an explicit output option.

```text
vibecheck brief PATH
  --mode overview|interview|review  question focus (default: overview)
  --out PATH                        write the 4-tab HTML study deck
  --html                            write HTML to a temp path outside the target
  --open                            open HTML in a browser (TTY only; implies --html)
  --markdown PATH                   write the portable Markdown guide; "-" is stdout
  --json PATH                       write BriefReport 2.2 JSON; "-" is stdout
  --lens NAME[,NAME...]             repeatable; default: all
  --max-questions N                 integer 1..30 (default: 12)
  --ai                              opt-in grounded AI coaching
  --ai-dry-run                      show the AI packet without a network call
  --ai-max-files N                  integer 1..30 (default: 8)
  --interactive                     TTY-only interview drill
  --offline                         guarantee zero outbound requests
  --config PATH                     explicit TOML configuration file
  --no-cache                        disable the content-hash cache
```

The HTML deck has four tabs: overview and flow cards, a reading-tour checklist with
`localStorage` progress, filterable flashcards with reveal/self-rating, and a production
scorecard with honest gaps and a copyable fix prompt. See [docs/brief.md](docs/brief.md)
for the full contract, exit codes, AI/offline split, and MCP tool details.

### `vibecheck verify PATH`

Compares the current tree with a baseline and checks that a fix is real.

```text
vibecheck verify PATH
  (--against PATH | --git-base REF) exactly one is required
  --offline                         zero outbound requests
  --fail-on [fix_now|fix_soon|minor|none]
  --json PATH                       write verify JSON; "-" is stdout
  --out PATH                        write the interactive verify report as HTML
  --config PATH                     explicit TOML configuration file
  --include PATTERN                 repeatable
  --exclude PATTERN                 repeatable
  --no-cache                        disable the content-hash cache
  --workers INTEGER                 worker count
  --runner-timeout FLOAT            per-runner timeout
```

Cheating still exits 1 even with `--fail-on none`: hiding a finding is not fixing it.

### `vibecheck doctor`

Reports which external scanners are installed, their bounded version string, the exact
install command for your operating system, the built-in rules that cover each gap, and the
configured resource limits. Doctor never scans your project and never uses the network.

```bash
vibecheck doctor          # compact on terminals narrower than 60 columns
vibecheck doctor --compact  # short inventory for phones or logs
vibecheck doctor --full     # versions, install commands, fallback rule IDs and limits
vibecheck doctor --json   # machine-readable doctor payload
```

The fallback count includes each distinct built-in rule listed for a missing tool
once, even when multiple tools share it. The full view also shows the total size
of the built-in catalog. Redirected text defaults to the full view.

### `vibecheck rules list` and `vibecheck rules explain RULE_ID`

Lists the canonical rule catalogue, filtered by `--category` (`secrets`, `auth`,
`supply_chain`, `baas`, `quality`) or `--source` (`builtin`, `external`, `ai`), and explains
one rule in plain English. Both accept `--json`.

### `vibecheck mcp`

Runs the stdio MCP server (newline-delimited JSON-RPC 2.0). stdout is reserved for protocol
frames; diagnostics go to stderr. See [MCP server](#mcp-server) below.

## Built-in coverage vs external scanners

External scanners add depth, but no safety check depends on a binary being installed.

| Layer | What runs | Needs a binary? | Offline? |
|---|---|---|---|
| Built-in checks | Secrets, placeholders, swallowed errors, undeclared imports, orphan routes, env hygiene, debug/CORS, auth/session, BaaS rules, deploy/Dockerfile rules, injection sinks | No | Yes |
| External scanners | Ruff, Bandit, pip-audit, Semgrep, Gitleaks, ESLint, npm audit | Yes | Local scanners yes; pip-audit and npm audit no |

`vibecheck doctor` maps every missing binary to concrete built-in rule IDs, so a missing tool
never becomes invisible. `--offline` guarantees zero outbound requests: npm audit,
pip-audit's advisory lookup, and the package-existence lookup are skipped and reported as
skipped, never silently passed.

## Architecture map and production lenses

`vibecheck map . --out map.html` writes one self-contained interactive SVG swimlane
explorer of your architecture: Client/UI → API & Routes → Logic & Services →
Data/Env/External, plus an Infra strip. It includes risk heatmaps, flow tracing, reading
order, scorecards, search, layer/risk filters, and a node inspector with copyable fix
prompts. Large repositories switch to a clustered view automatically (`--detail auto`
uses full file detail for 40 nodes or fewer) so a 1,162-file repo stays readable.

`--lens reliability|boundaries|architecture|ops|all` adds four Production Engineering
Lenses with 12 canonical rules and per-lens scorecards (`pass`, `warn`, `needs_work`).
`vibecheck scan --lens` opts in to the same findings; scanning without `--lens` stays
zero-noise. `--mermaid PATH` exports a sanitized, capped `flowchart LR` for docs and
pull requests.

## Interactive HTML report

`--out report.html` writes one self-contained file: inline CSS and vanilla JavaScript, no
CDN, no fonts, no network requests, and a strict Content-Security-Policy meta tag.

- Deploy readiness banner with concrete reasons.
- Filter pills for severity, confidence, and category, plus free-text search.
- **Priority view** and **Grouped by file** views.
- **Copy All Fix-Now Prompt** and a per-card **Copy fix prompt** button.
- Dark/light theme toggle built on CSS variables.
- Anti-cheat/diff scorecard and evidence when rendering a verify report.
- Every filename, snippet, and scanner message is HTML-escaped; hostile `<script>` content
  in a scanned repository stays inert data.

### Sample preview

```text
┌──────────────────────────────────────────────────────────────┐
│ DO NOT DEPLOY — CRITICAL LEAKS                               │
│ 1 fix-now issue, including 1 leaked secret                   │
│ 1 scanner did not run: pip-audit (not installed)             │
└──────────────────────────────────────────────────────────────┘
  Fix now 1     Fix soon 0     Minor 0

  [Fix now] [Fix soon] [Minor]   [Secrets] [Auth] [Supply Chain] [BaaS] [Quality]
  Search findings ................................  [Priority view] [Grouped by file]
  [Copy All Fix-Now Prompt]

  #1  FIX NOW · HIGH CONFIDENCE · SECRETS          config.py:3
      Hardcoded secret
      Found in the file: API_KEY = "AKIA************B3VC"
      What could happen: Anyone who can read the repository can use the key.
      [Copy fix prompt]
```

Generate a real one from the bundled samples:

```bash
vibecheck scan samples/leaky_app --offline --out leaky-report.html
```

## Verify and anti-cheat

```bash
vibecheck scan . --offline --json baseline.json
# ... change some code ...
vibecheck verify . --against baseline.json --offline --out verify-report.html
vibecheck verify . --git-base origin/main --offline
```

`verify` matches baseline and current findings by fingerprint first, then by canonical rule
plus path and overlapping lines. Anti-cheat detectors look at the changed diff for:

- added suppression markers (`# nosec`, `/* eslint-disable */`, `# type: ignore`, and
  friends),
- swallowed exceptions,
- tests weakened or deleted,
- secrets moved to another file instead of removed.

Verification is read-only: it never runs `git checkout`, never edits the index, and never
changes working-tree state.

## Machine-readable outputs

- `--json PATH` writes the canonical `schema_version: "2.0"` scan report. Every declared
  field is emitted in declaration order; enums serialize to their string values.
- `--sarif PATH` writes SARIF 2.1.0 with stable rule descriptors, relative artifact
  locations, and no source snippets.
- `--prompt-bundle PATH` writes a dependency-ordered Markdown remediation bundle.
- `--out PATH` writes the interactive HTML report.
- `vibecheck map --json PATH` writes the `schema_version: "2.1"` `RepoGraph`; the same
  command writes Mermaid with `--mermaid PATH` and an interactive architecture map with
  `--out PATH`.
- `vibecheck brief --json PATH` writes the canonical `schema_version: "2.2"` `BriefReport`;
  `--markdown PATH` writes a portable study guide and `--out` / `--html` write the 4-tab
  interactive study deck.

At most one output may target stdout with `-`. Output files are written atomically and never
created without an explicit option.

## MCP server

`vibecheck mcp` exposes the scanner, architecture graph, and study brief to any
MCP-compatible client over stdio. Tools: `vibecheck_scan`, `vibecheck_verify`,
`vibecheck_explain_rule`, `vibecheck_check_packages`, `vibecheck_deploy_readiness`,
`vibecheck_map`, `vibecheck_trace_flow`, and `vibecheck_brief` (redacted `BriefReport` 2.2,
bounded to 32,000 characters).

```json
{
  "mcpServers": {
    "vibecheck": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/xerxes0001/vibecheck", "vibecheck", "mcp"]
    }
  }
}
```

## GitHub Action

```yaml
name: VibeCheck

on: [pull_request]

jobs:
  vibecheck:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: xerxes0001/vibecheck@main
        with:
          path: .
          offline: "true"
          fail-on: fix_now
          sarif: vibecheck.sarif
          report: vibecheck-report.html
```

The action propagates the scan exit code and uploads the SARIF and HTML artifacts. See
`docs/ci.md` for the full example workflow.

## Optional AI review

AI review is off by default and never runs without opt-in. Enable it with `--ai` (or inspect
exactly what would be sent with `--ai-dry-run`). Network calls require all three environment
variables:

```bash
export VIBECHECK_AI_BASE_URL="https://your-endpoint.example/v1"
export VIBECHECK_AI_API_KEY="..."
export VIBECHECK_AI_MODEL="your-model-name"
vibecheck scan . --ai --ai-max-files 20 --out report.html
```

Prompts are built from redacted findings and capped file excerpts; target content is labelled
as untrusted data. AI findings can never suppress or downgrade a deterministic finding and
are capped at `fix_soon` severity and `low` confidence. `--ai --offline` is a usage error;
`--ai-dry-run` works offline because it opens no socket.

## Architecture

```text
                    scanned project (read-only, never executed)
                                    │
                                    ▼
   snapshot ──► ignore rules ──► file index ──► detect profile
                                    │
              ┌─────────────────────┴──────────────────────┐
              ▼                                            ▼
     built-in checks (15)                     external runners (7)
     in-process, no binaries                  bounded subprocesses
              │                                            │
              └─────────────────────┬──────────────────────┘
                                    ▼
          canonicalize ──► fingerprint merge ──► redact ──► readiness
                                    │
        ┌──────────────┬────────────┼──────────────┬──────────────┐
        ▼              ▼            ▼              ▼              ▼
   HTML report   JSON report   SARIF 2.1.0   prompt bundle    MCP / AI
```

The immutable `ScanReport` / `VerifyReport` models are the only seam between analysis and
presentation: every renderer and exporter is a projection of the same already-redacted
model. Read the full design in [docs/architecture.md](docs/architecture.md).

## Sample projects

VibeCheck ships six sample projects used by the test suite:

- `samples/insecure_app` — Python code problems: SQL injection, hardcoded password,
  swallowed errors, and more.
- `samples/leaky_app` — leaked credentials (fake AWS keys) and risky JavaScript.
- `samples/insecure_js` — JavaScript mistakes: `eval`, loose equality, an empty `catch`,
  unused variables, a duplicate key, and unreachable code.
- `samples/vulnerable_js` — an out-of-date npm dependency (`lodash` 4.17.15).
- `samples/messy_app` — every built-in check firing at once.
- `samples/clean_react_vite_ts` — a clean React + Vite + TypeScript + service-worker
  project that must produce zero findings (proves TypeScript and browser globals parse
  cleanly).

## Installation

```bash
uvx --from git+https://github.com/xerxes0001/vibecheck vibecheck tour .    # one-off tour
uvx --from git+https://github.com/xerxes0001/vibecheck vibecheck scan .    # one-off run
pipx install git+https://github.com/xerxes0001/vibecheck                  # permanent CLI install
```

*(A PyPI package name is not yet published — the bare `vibecheck` name on PyPI belongs to
an unrelated project, so install from GitHub until the official name is announced.)*

Core runtime dependencies are only `click==8.1.8` and `rich==13.9.4`. Optional extras:
`[dev]` (pytest + ruff); the `[ai]` and `[mcp]` extras are intent markers because those
layers use the standard library, plus the JSON schemas and prompt bundles.

## Compatibility with VibeCheck 1.x

- **Severity model**: v1 severities (`critical`, `high`, `medium`, `low`, `info`) became
  `fix_now`, `fix_soon`, and `minor`, with confidence and category as separate fields. Legacy
  severity spellings are accepted when reading old baselines.
- **JSON schema**: output is now `schema_version: "2.0"` with stable IDs and fingerprints. A
  v1 top-level findings array is still accepted by `verify --against`.
- **CLI**: the old no-op AI flag is removed; `--ai` is an explicit opt-in. `scan` no longer
  writes `vibecheck-report.html` by default; pass `--out`.
- **HTML report**: rebuilt as a self-contained interactive page with readiness, filters,
  grouping, and copy actions.
- **Merge**: findings are deduplicated by canonical rule ID and content fingerprint instead
  of line numbers, so IDs survive line shifts and reformatting.

## Development

```bash
pip install -e ".[dev]"
python -m pytest tests -q
ruff check src tests
```

Requires Python 3.11 or newer. Node.js is only needed to run the JavaScript scanners and
their tests.

## License

MIT — see [LICENSE](LICENSE). Based on [MaxwithU19/vibecheck](https://github.com/MaxwithU19/vibecheck).
