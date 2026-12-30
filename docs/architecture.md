# VibeCheck architecture

VibeCheck is a local, read-only security and quality scanner for AI-assisted projects. This
document describes how the pieces fit together in v2.0.

## Design invariants

1. **Strictly read-only on target repositories.** VibeCheck never imports or executes target
   code and never installs dependencies into the scanned project. It writes a file only when
   the user passes an explicit output path.
2. **Zero secret leakage everywhere.** Raw credentials are masked consistently across the
   terminal, HTML, JSON, SARIF, prompt bundles, MCP responses, and outbound AI payloads.
3. **Radical honesty over false reassurance.** Missing, failed, skipped, or timed-out
   scanners are reported by name with their reason. An incomplete scan is never shown as
   clean.
4. **Plain English first.** Every finding explains where it is, what is wrong, what could
   happen, and how to fix it.
5. **Offline deterministic core.** The base scan works without an LLM key or the network;
   `--offline` guarantees zero outbound requests.

## Module map

| Module | Responsibility |
|---|---|
| `models.py` | Frozen domain types, enums, serialization, fingerprint derivation, v1 coercion. |
| `config.py` | TOML/environment/CLI precedence and validated limits. |
| `ignore.py` | Gitignore-style matcher for `.vibecheckignore`, includes, excludes, mandatory excludes. |
| `filesystem.py` | Root-anchored, no-follow snapshot with bounded reads and content digests. |
| `redaction.py` | The single secret-masking implementation and recursive payload redactor. |
| `rules.py` | Canonical rule catalogue, aliases, source priority, rule listing. |
| `merge.py` | Canonicalization, fingerprint/line-overlap grouping, deterministic winner selection. |
| `cache.py` | Optional OS-user content-hash cache storing redacted findings only. |
| `engine.py` | Scan orchestration, deadlines, concurrency, statuses, readiness. |
| `checks/` | Built-in checks: protocol, registry, and check implementations. |
| `runners/` | External scanner adapters and the bounded subprocess helper. |
| `verify.py`, `diff.py`, `anticheat.py`, `baseline.py` | Baseline matching and anti-cheat verification. |
| `export/` | SARIF 2.1.0, prompt bundle, and CI comment renderers. |
| `report/html.py` | Escaped, self-contained, interactive single-file HTML report. |
| `report/text.py` | Markup-safe Rich terminal renderer. |
| `report/json.py` | Canonical, key-stable JSON serializer. |
| `doctor.py` | Offline scanner inventory, version probes, fallback coverage, install hints. |
| `mcp_server.py`, `mcp_tools.py` | Newline-delimited JSON-RPC 2.0 stdio MCP server and tools. |
| `ai/` | Optional, opt-in semantic review layer. |
| `cli.py` | Click command surface, exit codes, and atomic output writes. |

No feature module imports `cli.py`. No renderer imports a scanner or reads a target file. No
check or runner writes to disk.

## Data flow

### Scan

1. Resolve the target once. A file target becomes a one-file project rooted at its parent.
2. Load `vibecheck.toml`, then apply environment and CLI overrides.
3. Build the ignore matcher, then take a bounded snapshot of the tree in sorted path order.
4. Detect the project profile from snapshot names and parsed manifest metadata.
5. Schedule built-in checks and applicable external runners. Each task receives the same
   immutable context; there is no shared mutable state.
6. Validate adapter output: normalize paths, reject outside-root paths, assign canonical rule
   IDs, redact strings, compute fingerprints, and keep the original rule for provenance.
7. Merge duplicates deterministically and sort findings.
8. Compute `ScanSummary` and `DeployReadiness`.
9. Hand the immutable `ScanReport` to renderers and exporters only after the scan is done.

### Verify

1. Run a normal scan of the current tree.
2. Load the baseline from JSON (v2 or legacy v1 array) or a read-only `git diff` against
   `--git-base`.
3. Match baseline and current findings by fingerprint first, then by canonical rule plus
   path and overlapping line range.
4. Run anti-cheat detectors over changed lines and nearby context for suppression markers,
   swallowed exceptions, test sabotage, and moved secrets.
5. Classify every finding as `FIXED`, `STILL_OPEN`, `NEW`, or `CHEATED` and emit a
   `VerifyReport` with an anti-cheat scorecard.

### Doctor

1. Probe each external binary directly (never through a shell), with a two-second timeout.
2. Parse only a short, cleaned version line; redact and bound anything else.
3. Emit OS-specific install commands, the built-in rule IDs that cover each missing tool,
   and the configured resource limits.
4. Doctor never scans project files, never opens sockets, and always returns a valid report
   even when every tool is missing.

## Report surfaces

- **HTML** — one self-contained file with inline CSS and vanilla JavaScript, a strict
  Content-Security-Policy meta tag, server-side escaped cards, and `textContent`-only DOM
  updates. Readiness banner, filter pills, search, priority vs grouped-by-file views, copy
  actions, theme toggle, and verify anti-cheat evidence.
- **Terminal** — Rich `Text` objects with markup interpretation disabled and control
  sequences stripped, so bracketed text from a scanned repository renders literally.
- **JSON** — canonical `schema_version: "2.0"` output serialized straight from the model.
- **SARIF 2.1.0** — stable rule descriptors, relative artifact locations, no snippets.
- **Prompt bundle** — dependency-ordered Markdown for an assistant.
- **MCP** — the same canonical JSON through five stdio tools.
- **Doctor JSON** — inventory, fallback rule IDs, install hints, and limits.

Because every surface projects the same redacted model, completeness metadata and secret
masking cannot drift between them.

## Security model

- Target content is untrusted data: paths are normalized, symlinks are not followed, sizes
  and counts are capped, and scanner output is read through bounded pipes.
- Secrets are masked in one place (`redaction.py`) before findings cross the model boundary.
- HTML escaping covers text and attributes, strips C0/C1 controls, and escapes U+2028/U+2029;
  the report's script never builds markup from strings.
- Rich markup is never enabled for report data; ANSI/OSC sequences are removed.
- AI review is opt-in and receives only redacted, capped excerpts; `--offline` and `--ai`
  together are a usage error.

## Packaging and distribution

- `pyproject.toml` declares a Python 3.11+ package whose only runtime dependencies are
  `click==8.1.8` and `rich==13.9.4`, with empty `ai` and `mcp` extras for installation intent.
- Rules (`*.yml`, `*.mjs`), runner configs (`*.toml`), JSON schemas, and typosquat data live
  inside the `vibecheck` package and are bundled into the wheel.
- The multi-stage `Dockerfile` builds one runtime image with Python 3.11, Node 20, and all
  seven external scanners (Ruff, Bandit, pip-audit, Semgrep, Gitleaks, ESLint, and npm audit)
  pinned to explicit versions. Gitleaks is verified against its published SHA-256 checksum,
  Semgrep lives in its own virtualenv so its `rich~=13.5.2` constraint cannot conflict with
  VibeCheck's pinned `rich==13.9.4`, and `pip check` runs in every virtualenv. The runtime
  runs as the non-root `vibecheck` user.
- `uvx --from git+https://github.com/xerxes0001/vibecheck vibecheck`,
  `pipx install git+https://github.com/xerxes0001/vibecheck`, and Docker are first-class entry points.

## Testing

The test suite covers the model contract, config precedence, ignore semantics, redaction,
merge behavior, engine orchestration, each check and runner, verification classification,
anti-cheat detectors, exports, MCP protocol, AI settings, doctor, all three report renderers
(including hostile HTML/Markdown/control-byte inputs), and packaging contracts. Tests run
with `python -m pytest tests -q`.
