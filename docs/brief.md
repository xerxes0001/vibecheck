# VibeCheck Brief — Offline Study Guide & Interview Coach

`vibecheck brief PATH` turns the deterministic `RepoGraph` 2.1, `ScanReport`, and production
lens results into a portable study brief. It explains the system in plain English, walks the
most important request flows, builds a guided reading tour, generates grounded interview
questions, and reports production gaps honestly.

The deterministic core is read-only and offline. It never imports or executes target code,
never writes to the target repository, and requires no API key.

## Quickstart

```bash
# Terminal summary + TTY hint (writes nothing)
vibecheck brief samples/messy_app --offline

# Self-contained HTML study deck
vibecheck brief samples/messy_app --offline --html --open
vibecheck brief samples/messy_app --offline --out brief.html

# Portable Markdown study guide
vibecheck brief samples/messy_app --offline --mode interview --markdown brief.md
vibecheck brief samples/messy_app --offline --mode interview --markdown -

# Canonical BriefReport 2.2 JSON
vibecheck brief samples/messy_app --offline --json -
```

Open the [sanitized demo study deck](https://maxwithu19.github.io/vibecheck/demo/messy-app-brief.html) for a generated example.

## Command surface

```text
vibecheck brief PATH
  [--mode overview|interview|review]       default: overview
  [--out PATH]                             write HTML (not "-")
  [--html]                                 write HTML to a temp path outside the target
  [--open]                                 open HTML in a TTY (implies --html when --out is absent)
  [--markdown PATH]                        write Markdown; "-" is stdout
  [--json PATH]                            write BriefReport JSON; "-" is stdout
  [--lens NAME[,NAME...]]                  repeatable; default: all
  [--max-questions N]                      integer 1..30; default 12
  [--ai]                                   opt-in AI interview coach
  [--ai-dry-run]                           build the AI packet with zero network calls
  [--ai-max-files N]                       integer 1..30; default 8
  [--interactive]                          TTY-only interview drill
  [--offline]                              flag, default false
  [--config PATH]                          explicit TOML configuration file
  [--no-cache]                             disable the content-hash cache
```

Rules:

- `--out` and `--html` are mutually exclusive; `--out -` is a usage error.
- Only one of `--json -` or `--markdown -` may own stdout.
- `--open` opens a browser only in an interactive TTY and is a no-op in CI.
- `--interactive` requires a TTY and cannot be combined with `--json -` or `--markdown -`.
- `--ai --offline` without `--ai-dry-run` is a usage error.
- No output flags writes nothing. Explicit file outputs are written atomically; temporary
  HTML URLs always live outside the target tree.
- `--html` writes `vibecheck-brief-<slug>-<digest>.html` below the temp directory (or
  `XDG_RUNTIME_DIR`) and prints its path. When a machine payload is on stdout, diagnostics
  move to stderr so stdout stays pure.
- A TTY summary ends with:
  `Tip: add --html --open for the study deck, or --interactive to drill.`

### Exit codes

| Code | Meaning |
|---:|---|
| `0` | Brief completed, including `incomplete=true`, AI dry-run/failure, or an interactive quit. |
| `2` | Usage, configuration, missing target, invalid lens/output, I/O, or interrupt error. |

`brief` never emits exit code `1`.

### Modes

- **overview** (default): balances data-flow, security, and architecture questions.
- **interview**: prioritises architecture, data flow, security, and failure modes.
- **review**: prioritises security, operations, failure modes, and architecture.

Every mode still renders every section. The mode changes question ordering and the focus of
optional AI enrichment.

### Console drill

`--interactive` shows one grounded question at a time, accepts a typed answer, reveals
`what_it_tests`, the model answer, an honest gap note, and a follow-up, then records
`[g]ot it`, `[r]eview again`, `[s]kip`, or `[q]uit`. A session readiness scorecard is printed
at the end. Answers are redacted and never written to disk; drill progress is session-only.

## HTML study deck

`report/brief_html.py` renders one self-contained file with no CDN, fonts, or network
requests. It has four keyboard-operable tabs:

1. **Overview** — 30-second pitch, stack, layers, entrypoints, external services, env
   contract, and request-flow cards.
2. **Reading tour** — ordered checklist with per-step ownership, callers, targets, env vars,
   risks, and an understanding prompt. Progress is stored in `localStorage` under
   `vibecheck-brief-tour:<12-hex-content-key>` as `{"version":1,"checked":[...]}` and fails
   safely when storage is unavailable.
3. **Flashcards** — filterable by topic, difficulty, and deterministic/AI source; reveal
   answers, follow-ups, and self-ratings session-by-session.
4. **Production posture** — deploy readiness, all available lens scorecards, strengths,
   honest gaps, next steps, and a copyable high-priority fix prompt.

The page embeds the canonical BriefReport JSON in a safely escaped
`application/json` script element. It uses the shared `report/_assets.py` theme, CSP
(`default-src 'none'`), escaping, table wrapper, and clipboard helpers, and honours
`prefers-reduced-motion`. It is responsive at 1440px and 390px with no horizontal overflow.

## Markdown study guide

`export/brief_markdown.py` produces deterministic UTF-8 Markdown ending with a newline:

- metadata line (`schema 2.2 · mode ... · AI ... · incomplete ...`),
- 30-second pitch and system overview,
- optional Mermaid architecture sketch,
- numbered request flows,
- guided reading-tour checklist,
- interview questions in fixed `<details><summary>Show answer</summary>` blocks,
- production readiness and scorecard table,
- optional AI-generated sections clearly labelled,
- optional warnings.

All dynamic text is redacted and Markdown-escaped (`<`, `>`, `&`, backslashes, pipes).
Only the fixed `<details>` and `<summary>` tags are emitted as HTML; code uses a backtick
fence longer than any run inside the value.

## AI coach (opt-in)

The deterministic brief works with zero LLM configuration. `--ai` is an explicit opt-in and
needs all three environment variables:

```bash
export VIBECHECK_AI_BASE_URL="https://your-endpoint.example/v1"
export VIBECHECK_AI_API_KEY="..."
export VIBECHECK_AI_MODEL="your-model-name"
vibecheck brief . --ai --mode interview --out brief.html
```

- `--ai-dry-run` builds and reports the compact packet without constructing a client or
  making a network call; it works offline.
- The packet is bounded to the reading order, risk files, and hotspots (default 8 files,
  `--ai-max-files` up to 30) and passes through universal redaction.
- Repository content is labelled untrusted data. Every returned file/route/symbol is
  validated against the `FileIndex` and `RepoGraph`; ungrounded references are dropped and
  recorded in `excluded_symbols` / `excluded_routes`.
- Provider failures do not fail the command. The deterministic brief is emitted with
  `ai_status.state="failed"` and exit code `0`. Anything AI-generated is visibly labelled
  `AI-generated — validate before relying on it.`

## MCP tool

The MCP server exposes `vibecheck_brief` as its eighth tool:

```json
{
  "name": "vibecheck_brief",
  "inputSchema": {
    "type": "object",
    "properties": {
      "path": {"type": "string", "minLength": 1},
      "mode": {"type": "string", "enum": ["overview", "interview", "review"], "default": "overview"},
      "offline": {"type": "boolean", "default": true},
      "max_questions": {"type": "integer", "minimum": 1, "maximum": 30, "default": 10},
      "lens": {"type": ["string", "null"], "enum": [null, "reliability", "boundaries", "architecture", "ops", "all"], "default": null}
    },
    "required": ["path"],
    "additionalProperties": false
  }
}
```

`lens=null` runs all four lenses. `offline=true` never constructs an AI client.
`offline=false` only enriches when all three `VIBECHECK_AI_*` variables are configured;
otherwise it returns the deterministic brief with `ai_status.state="disabled"`.

The result is a fully redacted `BriefReport` schema 2.2 delivered in the standard MCP
envelope (`structuredContent` plus canonical JSON text). Responses are capped at 32,000
serialized characters. If trimming is required, the handler clears AI sections, drops
trailing questions/reading steps/flows, clears excluded refs, truncates long strings, drops
Mermaid, and caps scorecards/flows while keeping at least one of each. Trimming always sets
`incomplete=true` and adds a warning, and the final object still validates against the 2.2
schema.

## Redaction and safety

- Every derived string passes `redact_text`; JSON, HTML, Markdown, MCP, and AI prompts are
  redacted before leaving their boundary.
- Environment contracts record variable names and usage counts, never values.
- Target paths are represented as basename-redacted labels; all file references stay
  relative.
- Secrets and machine paths are tested against HTML, Markdown, JSON, and MCP outputs, and
  the demo is sanitized with zero machine paths.
- The brief is strictly read-only on target repositories.
