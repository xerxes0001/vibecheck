#!/usr/bin/env bash
# VibeCheck v2.1 release acceptance checks.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PYTHON="${PYTHON:-python3}"
export PYTHONPATH="$ROOT/src${PYTHONPATH:+:$PYTHONPATH}"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/vibecheck-v21-release.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT
PYTHON_BIN="$("$PYTHON" -c 'import sys; print(sys.executable)')"

echo "== full test suite =="
"$PYTHON" -m pytest tests -q

echo "== lint =="
if command -v ruff >/dev/null 2>&1; then
  ruff check src tests
elif "$PYTHON" -m ruff --version >/dev/null 2>&1; then
  "$PYTHON" -m ruff check src tests
else
  echo "ruff is not installed; skipping check"
fi

echo "== demo map artifact =="
MAP_JS="$TMP_DIR/map-inline.js"
"$PYTHON" - "$ROOT" "$MAP_JS" <<'PY'
import json
import re
import sys
from pathlib import Path

root = Path(sys.argv[1])
output = Path(sys.argv[2])
demo = root / "docs" / "demo" / "messy-app-map.html"
content = demo.read_text(encoding="utf-8")
assert "vc-map-root" in content
assert "default-src 'none'" in content
assert "application/json" in content
for forbidden in ("/root/", "/home/", "/tmp/", "http://", "https://", "AKIA"):
    assert forbidden not in content, forbidden
marker = 'id="vc-map-data">'
assert marker in content
payload = json.loads(content.split(marker, 1)[1].split("</script>", 1)[0])
assert payload["graph"]["schema_version"] == "2.1"
scripts = re.findall(
    r"<script(?P<attrs>[^>]*)>(?P<body>.*?)</script>",
    content,
    re.DOTALL,
)
inline = [
    body
    for attrs, body in scripts
    if "application/json" not in attrs and body.strip()
]
output.write_text("\n".join(inline), encoding="utf-8")
print(f"validated demo map: {len(payload['graph']['nodes'])} nodes")
PY
if [ -s "$MAP_JS" ] && command -v node >/dev/null 2>&1; then
  node --check "$MAP_JS"
fi

echo "== clean sample scan =="
"$PYTHON" -m vibecheck scan samples/clean_react_vite_ts \
  --offline --fail-on none --json "$TMP_DIR/clean-scan.json" >/dev/null
"$PYTHON" - "$TMP_DIR/clean-scan.json" <<'PY'
import json
import sys
from pathlib import Path
report = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
assert report["findings"] == [], report["findings"]
print("clean sample findings: 0")
PY

echo "== clean sample architecture map =="
"$PYTHON" -m vibecheck map samples/clean_react_vite_ts \
  --offline --lens all \
  --json "$TMP_DIR/clean-map.json" \
  --mermaid "$TMP_DIR/clean-map.mmd" \
  --out "$TMP_DIR/clean-map.html" >/dev/null
"$PYTHON" - "$TMP_DIR/clean-map.json" <<'PY'
import json
import sys
from pathlib import Path
graph = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
assert len(graph["lens_scorecards"]) == 4
assert not graph["metrics"]["orphan_node_ids"]
print(
    "clean sample map: "
    f"{len(graph['nodes'])} nodes, {len(graph['edges'])} edges, "
    f"{len(graph['flows'])} flows, "
    f"{len(graph['reading_order'])} reading steps"
)
PY

echo "== scale benchmark =="
SCALE_TARGET=""
PREPTRACKER_FILE="${TMPDIR:-/tmp}/preptracker-path.txt"
if [ -s "$PREPTRACKER_FILE" ]; then
  read -r CANDIDATE < "$PREPTRACKER_FILE"
  if [ -d "$CANDIDATE" ]; then
    SCALE_TARGET="$CANDIDATE"
  fi
fi
if [ -z "$SCALE_TARGET" ]; then
  SCALE_TARGET="$TMP_DIR/synthetic-scale"
  "$PYTHON" - "$ROOT/tests/fixtures/integration_v21/scale/generate.py" "$SCALE_TARGET" <<'PY'
import runpy
import sys
from pathlib import Path

generator = runpy.run_path(sys.argv[1])
generator["generate_scale_repo"](Path(sys.argv[2]))
PY
fi
SCALE_START="$(date +%s%N)"
"$PYTHON" -m vibecheck map "$SCALE_TARGET" \
  --offline --lens all \
  --json "$TMP_DIR/scale-map.json" \
  --mermaid "$TMP_DIR/scale-map.mmd" \
  --out "$TMP_DIR/scale-map.html" >/dev/null
SCALE_END="$(date +%s%N)"
SCALE_MS="$(( (SCALE_END - SCALE_START) / 1000000 ))"
SCALE_LINES="$(wc -l < "$TMP_DIR/scale-map.mmd" | tr -d ' ')"
"$PYTHON" - "$TMP_DIR/scale-map.json" "$TMP_DIR/scale-map.html" "$SCALE_MS" "$SCALE_LINES" <<'PY'
import json
import sys
from pathlib import Path

graph = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
html = Path(sys.argv[2]).read_text(encoding="utf-8")
runtime_ms = int(sys.argv[3])
mermaid_lines = int(sys.argv[4])
clustered_nodes = html.count('class="vc-node vc-cluster"')
print(
    f"scale map: {runtime_ms} ms, raw nodes {len(graph['nodes'])}, "
    f"clustered nodes {clustered_nodes}, Mermaid {mermaid_lines} lines"
)
assert len(graph["nodes"]) > 40
assert clustered_nodes > 0
PY

echo "== self scan and dogfood map =="
"$PYTHON" -m vibecheck scan . --offline --fail-on none \
  --json "$TMP_DIR/self-scan.json" >/dev/null
"$PYTHON" -m vibecheck map . --offline --lens all \
  --json "$TMP_DIR/self-map.json" >/dev/null
"$PYTHON" - "$TMP_DIR/self-scan.json" "$TMP_DIR/self-map.json" <<'PY'
import json
import sys
from pathlib import Path

scan = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
graph = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
assert scan["summary"]["fix_now"] == 0
assert scan["summary"]["fix_soon"] == 0
assert graph["metrics"]["cycles"] == []
assert 5 <= len(graph["reading_order"]) <= 8
print(
    "dogfood: "
    f"{scan['summary']['minor']} minor scan finding(s), "
    f"{len(graph['nodes'])} map nodes, {len(graph['edges'])} edges, "
    f"{len(graph['metrics']['orphan_node_ids'])} orphan module(s)"
)
PY

echo "== MCP graph tool smoke =="
"$PYTHON" - "$ROOT" <<'PY'
import json
import sys
from pathlib import Path

from vibecheck.mcp_tools import call_tool

fixture = (
    Path(sys.argv[1])
    / "tests"
    / "fixtures"
    / "integration_v21"
    / "multi_surface_app"
)
mapped = call_tool(
    "vibecheck_map",
    {
        "path": str(fixture),
        "offline": True,
        "detail": "clustered",
        "max_nodes": 20,
        "lens": "all",
    },
)
assert mapped["isError"] is False
map_data = mapped["structuredContent"]
assert map_data["schema_version"] == "2.1"
assert len(map_data["nodes"]) <= 20
assert len(map_data["lens_scorecards"]) == 4
assert len(json.dumps(map_data, separators=(",", ":"))) <= 32_000

traced = call_tool(
    "vibecheck_trace_flow",
    {"path": str(fixture), "target": "app.py", "offline": True},
)
assert traced["isError"] is False
trace_data = traced["structuredContent"]
assert trace_data["target"]["file"] == "app.py"
print(
    f"mcp smoke: {len(map_data['nodes'])} nodes, "
    f"{len(trace_data['edges'])} trace edges"
)
PY

echo "== anti-bloat report =="
"$PYTHON" - "$ROOT" <<'PY'
import sys
from pathlib import Path

root = Path(sys.argv[1])
files = sorted((root / "src" / "vibecheck").rglob("*.py"))
lines = sum(len(path.read_text(encoding="utf-8").splitlines()) for path in files)
print(f"src: {len(files)} Python files, {lines} lines (v2.0.1 baseline: 22,415 lines)")
PY

echo "== v2.1 release verification complete =="
if [ -n "$(git status --porcelain)" ]; then
  echo "warning: the working tree is not clean" >&2
fi
