# VibeCheck Architecture Map

VibeCheck v2.1 adds `vibecheck map`, a deterministic architecture view of a repository
built from one `RepoGraph` (`schema_version: "2.1"`). The same graph powers the
interactive HTML explorer, Mermaid export, the Production Lenses, and the two MCP graph
tools. Nothing parses source files twice: every surface consumes the graph produced from
the existing `FileIndex` snapshot and shared extractors.

The map is read-only and offline. In offline mode no network requests are made, and no
files are written unless you pass an explicit output flag.

Python entry points include `__main__.py` and modules declared in `[project.scripts]`
or `[project.gui-scripts]` in `pyproject.toml`. The map looks for a single matching
module or package in the manifest's directory or its `src/` folder. It uses indexed
files only and never imports the app. Entry points get priority in the reading tour.

## Quick start

```bash
# print the full RepoGraph 2.1 JSON to stdout
vibecheck map . --json -

# write a Mermaid flowchart
vibecheck map . --mermaid architecture.mmd

# write the interactive single-file HTML map
vibecheck map . --out vibecheck-map.html

# open a temporary HTML map in a browser (TTY only)
vibecheck map . --html --open

# evaluate all four Production Lenses and include scorecards
vibecheck map . --lens all --json -
```

## Command reference

```text
vibecheck map PATH
  --out PATH                        write the interactive HTML map (never "-")
  --html                            write the HTML map to a temp path outside the target
  --open                            open the HTML map in a browser; implies --html without --out
  --json PATH                       write RepoGraph 2.1 JSON; "-" is stdout
  --mermaid PATH                    write a Mermaid flowchart; "-" is stdout
  --mermaid-max-nodes N             show up to N individual nodes, overriding --detail for Mermaid
  --detail auto|clustered|full      HTML and Mermaid detail level (default: auto)
  --lens NAME[,NAME...]             repeatable; default: all
  --offline                         flag, default false; guarantees zero outbound requests
  --config PATH                     explicit TOML configuration file
  --no-cache                        disable the content-hash cache
```

- `PATH` must be an existing file or directory.
- Pure machine outputs go to stdout with `-`. Selecting both `--json -` and
  `--mermaid -` is a usage error (exit 2).
- `--html` writes to a deterministic temporary path outside the scanned target and prints
  `HTML map: <path>`; the hint goes to stderr when a machine payload is on stdout.
- `--open` implies `--html` when `--out` is absent. A browser is opened only in an
  interactive TTY and never in CI.
- `map` never uses `--fail-on` and never fails because of findings. Exit code `0` means a
  graph was produced (even when `incomplete: true`); exit code `2` means a usage error, a
  missing target, an invalid config or lens selection, an output I/O failure, or an
  internal failure. `SIGINT` exits 2 without partial writes.
- Without an explicit output flag the command writes nothing, including in CI and
  non-interactive shells.

## Detail levels

`--detail` applies to both HTML and Mermaid. Each format chooses its own `auto` view:

| Value | HTML | Mermaid |
| --- | --- | --- |
| `auto` (default) | Full view up to 40 nodes, otherwise clustered. | Full view if the graph has at most 120 nodes and the diagram fits in 200 lines, otherwise clustered. |
| `clustered` | Directory/domain clusters with drill-down. | Up to 24 clusters in 200 lines. |
| `full` | Individual nodes up to the HTML limit. | Up to 120 individual nodes without the 200-line limit. |

The HTML root exposes `data-detail` (requested) and `data-detail-effective` (resolved)
so tests and tooling can verify the rendered mode.

## Production Lenses

`--lens` is repeatable and accepts comma-separated names: `reliability`, `boundaries`,
`architecture`, `ops`, or `all`. `vibecheck map` defaults to `all`; `vibecheck scan`
defaults to none so an ordinary scan stays zero-noise.

Each lens produces a scorecard (`pass`, `warn`, or `needs_work`) with a 0–100 score, a
rationale, and its most frequent rules:

```text
score = max(0, 100 - 25*fix_now - 10*fix_soon - 3*minor)
pass        = no findings
warn        = no fix_now findings and score >= 80
needs_work  = otherwise
```

The 12 canonical lens rules are registered in `vibecheck rules list`:

| Lens | Rules |
| --- | --- |
| `reliability` | `missing-outbound-timeout`, `missing-error-boundary`, `missing-healthcheck` |
| `boundaries` | `inconsistent-route-auth`, `client-direct-db-import`, `unbounded-list-query` |
| `architecture` | `circular-dependency`, `god-module`, `orphan-module` |
| `ops` | `missing-lockfile`, `unstructured-server-logging`, `missing-dockerignore` |

Invalid lens names exit 2 before any scanning or map building starts.

## JSON output

`--json PATH` writes the canonical `RepoGraph` (`schema_version: "2.1"`) with declaration
order preserved: `generated_at`, `target`, `nodes`, `edges`, `flows`, `reading_order`,
`clusters`, `metrics`, `lens_scorecards`, `incomplete`. The schema is published at
`src/vibecheck/schemas/repo-graph-2.1.schema.json` and round-trips through
`repo_graph_to_dict` / `repo_graph_from_dict`.

Every label, route path, environment name, and edge text is redacted before it reaches
JSON, Mermaid, HTML, or MCP output.

## Mermaid export

`--mermaid PATH` renders a `flowchart LR`. Use `--detail clustered` for an overview
or `--mermaid-max-nodes N` for up to N individual nodes grouped by layer. The latter
overrides `--detail` and the default node and line limits for Mermaid only. For example,
this writes a clustered HTML map and a Mermaid diagram of up to 20 individual nodes:

```bash
vibecheck map . --detail clustered --out map.html --mermaid map.mmd --mermaid-max-nodes 20
```

- Identifiers are sequential (`n001` for nodes, `c001` for clusters); raw text never becomes an ID.
- Labels are sanitized: control characters and newlines collapse to spaces, quotes,
  brackets, braces, parentheses, pipes, `#`, and `;` are neutralized, text is truncated,
  and `click`, `href`, `javascript:`, `call`, and `style=` directives are never emitted.
- Labels are capped at 48 characters. `%%` comments report omissions.
- Output is deterministic for the same graph and parameters.

## Interactive HTML map

`--out`, `--html`, and `--open` write one self-contained HTML file:

- No CDNs, fonts, or libraries; embedded CSS and vanilla JavaScript only.
- A strict Content-Security-Policy (`default-src 'none'`) and JSON escaping (`<`, `>`,
  `&`, U+2028/U+2029) keep repository text inert.
- Swimlanes: Client/UI → API & Routes → Logic & Services → Data/Env/External, plus an
  Infra strip.
- Risk heatmap overlay, upstream/downstream flow tracing, flows bar, reading order,
  scorecard strip, search, pan/zoom/reset, layer and risk filter pills, and a node
  inspector drawer with a copyable fix prompt.
- Rendering caps: 250 nodes, 60 clusters, 600 edges, 24 flows, and 8 findings per node.
  When anything is capped, the root sets `data-truncated="true"` and `#vc-truncation`
  explains what was omitted.
- Keyboard accessible, WCAG contrast, dark/light themes, and no horizontal overflow at
  390 px and 1440 px.

The bundled demo was generated from the small fixture in
`tests/fixtures/map_cli/messy-app` and contains no machine paths or secrets:
[docs/demo/messy-app-map.html](https://maxwithu19.github.io/vibecheck/demo/messy-app-map.html).

## MCP graph tools

The stdio server exposes the same graph to agents with two tools:

### `vibecheck_map`

```json
{
  "path": ".",
  "offline": true,
  "detail": "clustered",
  "max_nodes": 60,
  "lens": null
}
```

- `path` is required. `offline` defaults to `true`.
- `detail` is `auto`, `clustered` (default), or `full`. `auto` resolves to `full` when
  the graph fits within `max_nodes`, otherwise `clustered`.
- `max_nodes` is 1–500 (default 60). `lens` is `null` (no lens findings or scorecards) or
  one of `reliability`, `boundaries`, `architecture`, `ops`, `all`.
- The response includes `schema_version`, `generated_at`, `target`, `detail`, `nodes`,
  `node_count`, `truncated`, `truncation` (`shown`, `total`, `max_nodes`,
  `omitted_nodes`), `edges`, `edge_count`, `clusters`, `flows`, `flow_count`,
  `reading_order`, `metrics`, `lens_scorecards`, `findings`, and `incomplete`.
- `node_count`, `edge_count`, and `flow_count` report the full graph totals; the
  corresponding arrays are capped and `truncation` explains what was omitted.
- Caps: `nodes` ≤ `max_nodes`; `edges` ≤ `2 * max_nodes` and only between shown nodes;
  `clusters` ≤ 40; `flows` ≤ 20; `reading_order` ≤ 8; `findings` ≤ `max_nodes` sorted by
  severity then id.
- Responses are bounded to 32,000 serialized characters. When over budget the tool drops
  findings, then flows, then edges, then clusters, then trailing nodes, and updates
  `truncated` and the truncation metadata.

### `vibecheck_trace_flow`

```json
{"path": ".", "target": "src/app.py", "offline": true}
```

`target` resolves in order: exact node ID, exact normalized file path, exact route path,
then a case-insensitive substring match on label, file, or node ID. The response returns
the matched node plus bounded upstream callers, downstream targets, flows, edges,
environment variables, external services, data tables, and relevant findings. Caps: 40
upstream and 40 downstream neighbors, 10 flows, 80 edges, 20 env/external/table entries,
and 20 findings. An unknown target returns `isError: false`, `target: null`, and empty
collections so an agent can retry.

Both tools are strictly read-only and redact every string before leaving the process.

## Anti-bloat and determinism

- One `RepoGraph` is built from the existing `FileIndex`; the map, lenses, Mermaid, and
  MCP surfaces never re-parse source files.
- Shared extractors under `src/vibecheck/graph/extractors/` are the single source of truth
  for routes, imports, env reads, guards, external calls, database queries, and manifests.
- Output is deterministic: fixed sort keys everywhere, no clock inside algorithms (only
  `generated_at`), and no randomness.
- The target repository is never modified; only explicit output paths are written
  atomically.
