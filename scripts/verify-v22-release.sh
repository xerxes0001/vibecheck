#!/usr/bin/env bash
# VibeCheck v2.2 release acceptance checks.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PYTHON="${PYTHON:-python3}"
export PYTHONPATH="$ROOT/src${PYTHONPATH:+:$PYTHONPATH}"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/vibecheck-v22-release.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "== full test suite =="
"$PYTHON" -m pytest tests -q

echo "== lint =="
if command -v ruff >/dev/null 2>&1; then
  ruff check src tests
elif "$PYTHON" -m ruff --version >/dev/null 2>&1; then
  "$PYTHON" -m ruff check src tests
else
  echo "ruff is required for release verification" >&2
  exit 1
fi

echo "== release metadata =="
"$PYTHON" - <<'PY'
import tomllib
from pathlib import Path

import vibecheck

root = Path.cwd()
project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
assert project["project"]["version"] == "2.2.1"
assert vibecheck.__version__ == "2.2.1"
print("version: 2.2.1")
PY

echo "== demo study deck =="
BRIEF_JS="$TMP_DIR/brief-inline.js"
"$PYTHON" - "$ROOT" "$BRIEF_JS" <<'PY'
import json
import re
import sys
from pathlib import Path

root = Path(sys.argv[1])
output = Path(sys.argv[2])
demo = root / "docs" / "demo" / "messy-app-brief.html"
content = demo.read_text(encoding="utf-8")
assert 'id="vc-brief-root"' in content
assert 'data-schema="2.2"' in content
assert "default-src 'none'" in content
assert content.count('http-equiv="Content-Security-Policy"') == 1
for tab in (
    "vc-tab-overview",
    "vc-tab-tour",
    "vc-tab-flashcards",
    "vc-tab-posture",
):
    assert f'id="{tab}"' in content
for required in (
    "vibecheck-brief-tour:",
    'id="vc-brief-data"',
    'data-copy-target="vc-fix-prompt"',
):
    assert required in content
for forbidden in (
    "/root",
    "/home/",
    "/tmp/",
    "\\Users\\",
    "http://",
    "https://",
    "<link",
    "<script src",
    "@import",
    "AKIA1234567890B3VC",
):
    assert forbidden not in content, forbidden
marker = 'id="vc-brief-data">'
payload = json.loads(content.split(marker, 1)[1].split("</script>", 1)[0])
assert payload["schema_version"] == "2.2"
scripts = re.findall(
    r'<script(?![^>]*type="application/json")[^>]*>(.*?)</script>',
    content,
    flags=re.DOTALL,
)
inline = [body for body in scripts if body.strip()]
assert inline
output.write_text("\n".join(inline), encoding="utf-8")
print(
    f"validated demo brief: {len(payload['reading_tour'])} tour steps, "
    f"{len(payload['questions'])} questions"
)
PY
if [ -s "$BRIEF_JS" ] && command -v node >/dev/null 2>&1; then
  node --check "$BRIEF_JS"
fi

echo "== clean sample brief =="
"$PYTHON" -m vibecheck brief samples/clean_react_vite_ts \
  --offline --lens all \
  --json "$TMP_DIR/clean-brief.json" >/dev/null
"$PYTHON" - "$TMP_DIR/clean-brief.json" <<'PY'
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
assert payload["schema_version"] == "2.2"
assert payload["target"] == "clean_react_vite_ts"
assert len(payload["posture"]["lens_scorecards"]) == 4
assert len(payload["mermaid"].splitlines()) <= 200
serialized = json.dumps(payload, ensure_ascii=False)
for forbidden in ("/root/", "/home/", "/tmp/", "AKIA1234567890B3VC"):
    assert forbidden not in serialized, forbidden
print(
    f"clean sample brief: {len(payload['reading_tour'])} tour steps, "
    f"{len(payload['questions'])} questions, "
    f"{len(payload['mermaid'].splitlines())} Mermaid lines"
)
PY

echo "== self scan, self map, and dogfood brief =="
"$PYTHON" -m vibecheck scan . --offline --fail-on none \
  --json "$TMP_DIR/self-scan.json" >/dev/null
"$PYTHON" -m vibecheck map . --offline --lens all \
  --json "$TMP_DIR/self-map.json" >/dev/null
"$PYTHON" -m vibecheck brief . --offline --mode interview \
  --json "$TMP_DIR/self-brief.json" >/dev/null
"$PYTHON" - "$TMP_DIR/self-scan.json" "$TMP_DIR/self-map.json" \
  "$TMP_DIR/self-brief.json" <<'PY'
import json
import sys
from pathlib import Path

scan = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
graph = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
brief = json.loads(Path(sys.argv[3]).read_text(encoding="utf-8"))
assert scan["summary"]["fix_now"] == 0
assert scan["summary"]["fix_soon"] == 0
assert graph["metrics"]["cycle_count"] == 0
assert graph["metrics"]["cycles"] == []
assert graph["metrics"]["orphan_node_ids"] == []
map_arch = {
    card["lens"]: card for card in graph["lens_scorecards"]
}["architecture"]
assert map_arch["status"] == "pass"
assert map_arch["score"] >= 90
assert map_arch["finding_count"] == 0
brief_arch = {
    card["lens"]: card for card in brief["posture"]["lens_scorecards"]
}["architecture"]
assert brief_arch["status"] == "pass"
assert brief_arch["score"] >= 90
assert brief_arch["finding_count"] == 0
serialized = json.dumps(brief, ensure_ascii=False)
for forbidden in ("/root/", "/home/", "/tmp/"):
    assert forbidden not in serialized, forbidden
print(
    f"dogfood: 0 blockers, architecture pass {map_arch['score']}, "
    f"{len(graph['nodes'])} nodes, {len(graph['edges'])} edges, "
    f"{len(brief['reading_tour'])} tour steps"
)
PY

echo "== scale brief benchmark =="
SCALE_TARGET="$TMP_DIR/scale"
"$PYTHON" - "$ROOT/tests/fixtures/integration_v21/scale/generate.py" \
  "$SCALE_TARGET" <<'PY'
import runpy
import sys
from pathlib import Path

generator = runpy.run_path(sys.argv[1])
generator["generate_scale_repo"](Path(sys.argv[2]))
PY
SCALE_FILES="$(find "$SCALE_TARGET" -type f | wc -l | tr -d ' ')"
SCALE_START="$(date +%s%N)"
"$PYTHON" -m vibecheck brief "$SCALE_TARGET" \
  --offline --mode interview --max-questions 10 \
  --json "$TMP_DIR/scale-brief.json" >/dev/null
SCALE_END="$(date +%s%N)"
SCALE_MS="$(( (SCALE_END - SCALE_START) / 1000000 ))"
"$PYTHON" - "$TMP_DIR/scale-brief.json" "$SCALE_FILES" "$SCALE_MS" <<'PY'
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
source_files = int(sys.argv[2])
runtime_ms = int(sys.argv[3])
mermaid_lines = len(payload["mermaid"].splitlines())
assert source_files >= 500
assert runtime_ms < 15_000
assert 0 < mermaid_lines <= 200
assert len(payload["flows"]) <= 8
assert len(payload["reading_tour"]) <= 8
assert len(payload["questions"]) <= 10
print(
    f"scale brief: {source_files} files, {runtime_ms} ms, "
    f"{mermaid_lines} Mermaid lines"
)
PY

echo "== interview Markdown sample =="
"$PYTHON" -m vibecheck brief samples/messy_app \
  --offline --mode interview \
  --markdown "$TMP_DIR/messy-brief.md" >/dev/null
"$PYTHON" - "$TMP_DIR/messy-brief.md" <<'PY'
import sys
from pathlib import Path

markdown = Path(sys.argv[1]).read_text(encoding="utf-8")
assert markdown.startswith("# VibeCheck Brief")
assert "## Interview questions" in markdown
assert "<details>" in markdown
for forbidden in ("/root/", "/home/", "/tmp/", "AKIA1234567890B3VC"):
    assert forbidden not in markdown, forbidden
print(f"messy sample Markdown: {len(markdown.splitlines())} lines")
PY

echo "== MCP brief smoke =="
"$PYTHON" - "$ROOT" <<'PY'
import json
import sys
from pathlib import Path

from vibecheck.mcp_tools import call_tool, list_tools

root = Path(sys.argv[1])
names = [tool["name"] for tool in list_tools()]
assert names == [
    "vibecheck_scan",
    "vibecheck_verify",
    "vibecheck_explain_rule",
    "vibecheck_check_packages",
    "vibecheck_deploy_readiness",
    "vibecheck_map",
    "vibecheck_trace_flow",
    "vibecheck_brief",
]
fixture = (
    root / "tests" / "fixtures" / "integration_v22" / "surface_app"
)
result = call_tool(
    "vibecheck_brief",
    {
        "path": str(fixture),
        "mode": "interview",
        "offline": True,
        "max_questions": 10,
    },
)
assert result["isError"] is False
payload = result["structuredContent"]
assert json.loads(result["content"][0]["text"]) == payload
canonical = json.dumps(
    payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
)
assert payload["schema_version"] == "2.2"
assert len(canonical) <= 32_000
for forbidden in ("/root/", "/home/", "/tmp/", "AKIA1234567890B3VC"):
    assert forbidden not in canonical, forbidden
print(f"mcp brief: {len(names)} tools, {len(canonical)} payload chars")
PY

echo "== v2.2 release verification complete =="
if [ -n "$(git status --porcelain)" ]; then
  echo "warning: the working tree is not clean" >&2
fi
