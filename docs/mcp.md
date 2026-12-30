# VibeCheck MCP Server

VibeCheck ships a local stdio MCP server. It exposes the same deterministic scan,
verification, rule, package, deploy-readiness, architecture-map, and study-brief services as
the CLI without writing into the target project.

Start the server with:

```bash
vibecheck mcp
```

The transport is newline-delimited JSON-RPC 2.0 over stdin/stdout. Stdout is reserved
exclusively for protocol-only response frames: diagnostics and logs go to stderr, and the
server imports without emitting anything. Each input line is capped at 1 MiB. The server
supports MCP protocol version `2025-06-18` and echoes a compatible requested protocol version
during `initialize`.

## Tools

Every tool uses `additionalProperties: false` and returns the standard MCP envelope:
`content: [{"type": "text", "text": "<canonical JSON>"}]`, `structuredContent`, and
`isError: false`. Operational problems return `isError: true` with a redacted message. All
responses pass through VibeCheck's universal redactor before leaving the process.

| Tool | Required | Optional defaults | Structured result |
| --- | --- | --- | --- |
| `vibecheck_scan` | `path` | `offline=true`, `fail_on="fix_now"`, `limit=25`, `offset=0`, `summary_only=false` | `{"report": ScanReport, "exit_code": 0\|1, "pagination": Pagination}` |
| `vibecheck_verify` | `path` plus exactly one of `baseline_json` or `git_base` | `offline=true`, `fail_on="fix_now"`, `limit=25`, `offset=0`, `summary_only=false` | `{"report": VerifyReport, "exit_code": 0\|1, "pagination": Pagination}` |
| `vibecheck_explain_rule` | `rule_id` | none | `{"rule": RuleMetadata}` |
| `vibecheck_check_packages` | `path` | `offline=false` | `{"report": PackageCheckReport}` |
| `vibecheck_deploy_readiness` | `path` | `offline=true` | `{"readiness": DeployReadiness, "summary": ScanSummary}` |
| `vibecheck_map` | `path` | `offline=true`, `detail="clustered"`, `max_nodes=60`, `lens=null` | Budgeted RepoGraph 2.1 summary (`nodes`, `edges`, `clusters`, `flows`, `reading_order`, `metrics`, `lens_scorecards`, `findings`) |
| `vibecheck_trace_flow` | `path`, `target` | `offline=true` | Bounded neighborhood (`target`, `upstream`, `downstream`, `flows`, `edges`, `env`, `external_services`, `db_tables`, `findings`) |
| `vibecheck_brief` | `path` | `mode="overview"`, `offline=true`, `max_questions=10`, `lens=null` | Redacted `BriefReport` schema 2.2 (flows, reading tour, questions, posture, optional Mermaid) |

`baseline_json` is a JSON string containing a v2 report object or a legacy top-level array of
findings. `git_base` is a Git ref to diff against. Invalid enums, extra fields, missing paths,
out-of-range pagination values, and malformed baseline JSON produce a tool-level `isError`
response rather than killing the protocol loop.

## Brief tool (v2.2)

`vibecheck_brief` builds the deterministic offline study brief described in
[docs/brief.md](brief.md): overview, request flows, guided reading tour, grounded interview
questions, production posture, and a Mermaid architecture sketch.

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
      "lens": {
        "type": ["string", "null"],
        "enum": [null, "reliability", "boundaries", "architecture", "ops", "all"],
        "default": null
      }
    },
    "required": ["path"],
    "additionalProperties": false
  }
}
```

- `lens=null` runs all four lenses so `posture.lens_scorecards` contains the full set.
- `offline=true` (the default) never constructs an AI client.
- `offline=false` enriches only when `VIBECHECK_AI_BASE_URL`, `VIBECHECK_AI_API_KEY`, and
  `VIBECHECK_AI_MODEL` are all configured; otherwise it returns the deterministic brief with
  `ai_status.state="disabled"`. Provider failures are recorded in `ai_status` and never
  raised as protocol errors.
- The structured result is a redacted `BriefReport` schema 2.2 in `structuredContent` and
  canonical JSON text. Source schema: `schemas/brief-2.2.schema.json`.

### 32,000-character budget

Every response is bounded to 32,000 serialized characters. Over-budget responses are
trimmed deterministically and marked `incomplete=true` with a warning. The order is: clear
`ai_sections`; drop trailing questions, reading steps, then flows (keeping at least one);
clear `excluded_symbols`/`excluded_routes`; truncate question and overview strings; cap
Mermaid at 8,000 chars; drop Mermaid and warnings beyond 10; keep one scorecard; then reduce
flows, reading steps, and questions to one with short strings. The trimmed payload continues
to satisfy the schema 2.2 shape.

## Graph tools (v2.1)

Both graph tools read the target through the same read-only `FileIndex` snapshot as
`vibecheck scan`. Offline mode makes no network requests; the default for both tools is
`offline=true`.

### `vibecheck_map`

Returns a token-budgeted, redacted `RepoGraph` 2.1 summary.

| Parameter | Type | Default | Meaning |
| --- | --- | --- | --- |
| `path` | string, required | — | Local file or directory to map. |
| `offline` | boolean | `true` | Disable outbound network lookups. |
| `detail` | `"auto"`, `"clustered"`, or `"full"` | `"clustered"` | Node detail level. `auto` resolves to `full` when the graph fits within `max_nodes`, otherwise `clustered`. |
| `max_nodes` | integer, 1–500 | `60` | Maximum nodes returned. |
| `lens` | `null` or one of `reliability`, `boundaries`, `architecture`, `ops`, `all` | `null` | Run a production lens. `null` returns no lens findings or scorecards. |

The structured result contains `schema_version`, `generated_at`, `target`, `detail`,
`nodes`, `node_count`, `truncated`, `truncation` (`shown`, `total`, `max_nodes`,
`omitted_nodes`), `edges`, `edge_count`, `clusters`, `flows`, `flow_count`,
`reading_order`, `metrics`, `lens_scorecards`, `findings`, and `incomplete`.

Caps: `nodes` ≤ `max_nodes`; `edges` ≤ `2 * max_nodes` and only between shown nodes;
`clusters` ≤ 40; `flows` ≤ 20; `reading_order` ≤ 8; `findings` ≤ `max_nodes` sorted by
severity then id. Clustered output keeps one representative node per cluster first, then
fills by layer and node ID. If a response exceeds 32,000 serialized characters, the
handler drops findings, then flows, then edges, then clusters, then trailing nodes, and
updates `truncated` and `truncation`.

### `vibecheck_trace_flow`

Returns a focused neighborhood for one node. `target` resolves in order: exact node ID,
exact normalized file path, exact route path, then a case-insensitive substring on label,
file, or node ID.

```json
{
  "schema_version": "2.1",
  "generated_at": "2026-12-27T00:00:00Z",
  "target": {
    "query": "app.py",
    "node_id": "entry:app.py",
    "kind": "entrypoint",
    "layer": "api",
    "label": "app.py",
    "file": "app.py",
    "line": null,
    "role_summary": "",
    "cluster": "cluster:root"
  },
  "matches": 1,
  "upstream": [],
  "downstream": [{"node_id": "route:app.py:13:/api/users", "depth": 1, "via_kind": "handles_route"}],
  "flows": [],
  "edges": [],
  "env": ["OPENAI_API_KEY"],
  "external_services": ["openai"],
  "db_tables": [],
  "findings": [],
  "truncated": false,
  "incomplete": false
}
```

Caps: 40 upstream and 40 downstream neighbors (depth ≤ 6), 10 flows, 80 edges, 20
env/external/table entries each, and 20 findings. An unknown target returns
`isError: false`, `target: null`, `matches: 0`, and empty collections so an agent can
retry. Every field is redacted before serialization.

See [docs/map.md](map.md) for the full CLI, lens, Mermaid, and HTML map contract.

## Context budgeting and pagination

`vibecheck_scan` and `vibecheck_verify` accept four optional budget controls:

| Parameter | Type | Default | Meaning |
| --- | --- | --- | --- |
| `limit` | integer, 1–200 | `25` | Maximum findings returned in `report.findings`. A hard cap of 200 is enforced. |
| `offset` | integer, 0 or higher | `0` | Number of matching findings to skip before returning a page. |
| `min_severity` | `"fix_now"`, `"fix_soon"`, or `"minor"` | all severities | Lowest severity to include; rows below the threshold are omitted. |
| `summary_only` | boolean | `false` | Return summary and readiness with an empty `report.findings` array. |

Both tools return a `pagination` object alongside `report` and `exit_code`:

```json
{
  "total_findings": 42,
  "returned_findings": 25,
  "truncated": true,
  "next_offset": 25,
  "omitted_by_severity": 3
}
```

- `total_findings` is the number of findings in the full report before severity filtering and
  pagination.
- `returned_findings` is the number of entries in this response's `report.findings` array.
- `omitted_by_severity` is how many findings `min_severity` excluded from the listing.
- `truncated` is true when more findings match the severity filter after the returned page, or
  when `summary_only` hides matching findings.
- `next_offset` is the offset to request next when `truncated` is true, otherwise `null`.

`report.summary`, `report.readiness`, `report.scorecard`, and `exit_code` are always computed
from the complete finding set, never from the paginated slice. Only `report.findings` is
truncated, so an agent can preview the context cost with `summary_only` and then page through
the findings it actually needs.

## Example session

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{}}}
```

```json
{"jsonrpc":"2.0","method":"notifications/initialized"}
```

```json
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"vibecheck_scan","arguments":{"path":".","offline":true,"fail_on":"fix_now"}}}
```

Send each object as a single line. Close stdin to exit cleanly. Unknown methods return JSON-RPC
error `-32601`; invalid requests and arguments return `-32600` or `-32602`; malformed JSON
returns `-32700`.

## Client configuration

All clients use the same local command: `vibecheck mcp`. No HTTP port is opened.

### Claude Code

Project-scoped `.mcp.json`:

```json
{
  "mcpServers": {
    "vibecheck": {
      "command": "vibecheck",
      "args": ["mcp"]
    }
  }
}
```

You can also register it from the CLI:

```bash
claude mcp add vibecheck -- vibecheck mcp
```

### Cursor

`~/.cursor/mcp.json` or project-scoped `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "vibecheck": {
      "command": "vibecheck",
      "args": ["mcp"]
    }
  }
}
```

### OpenCode

`opencode.json`:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "vibecheck": {
      "type": "local",
      "command": ["vibecheck", "mcp"],
      "enabled": true
    }
  }
}
```

### Windsurf

`~/.codeium/windsurf/mcp_config.json`:

```json
{
  "mcpServers": {
    "vibecheck": {
      "command": "vibecheck",
      "args": ["mcp"]
    }
  }
}
```

## Safety notes

- The server only reads the requested local path. It never writes report files into the target.
- Paths that do not exist and configuration errors return `isError: true`.
- Secrets are masked in findings, scanner diagnostics, readiness reasons, and verification
  evidence before they are serialized into `content` or `structuredContent`.
- Keep stdout free of custom output. External MCP clients treat every stdout line as a
  protocol-only JSON-RPC frame.
