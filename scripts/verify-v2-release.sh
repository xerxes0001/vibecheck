#!/usr/bin/env bash
# VibeCheck v2.0 release acceptance: focused + full tests and report validation.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PYTHON="${PYTHON:-python3}"
export PYTHONPATH="$ROOT/src${PYTHONPATH:+:$PYTHONPATH}"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/vibecheck-release.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "== focused integration tests =="
"$PYTHON" -m pytest tests/e2e -v

echo "== full test suite =="
"$PYTHON" -m pytest tests -v

echo "== doctor =="
"$PYTHON" -m vibecheck doctor --json > "$TMP_DIR/doctor.json"

echo "== self scan =="
"$PYTHON" -m vibecheck scan . --offline --fail-on none \
  --json "$TMP_DIR/scan.json" \
  --sarif "$TMP_DIR/scan.sarif" \
  --prompt-bundle "$TMP_DIR/scan.md" \
  --out "$TMP_DIR/scan.html" > /dev/null

echo "== validate outputs =="
"$PYTHON" -c '
import json
import sys
from pathlib import Path

out = Path(sys.argv[1])
scan = json.loads((out / "scan.json").read_text(encoding="utf-8"))
assert scan["schema_version"] == "2.0", scan.get("schema_version")
sarif = json.loads((out / "scan.sarif").read_text(encoding="utf-8"))
assert sarif["version"] == "2.1.0"
run = sarif["runs"][0]
assert run["tool"]["driver"]["name"] == "vibecheck"
doctor = json.loads((out / "doctor.json").read_text(encoding="utf-8"))
assert doctor["schema_version"] == "2.0"
assert (out / "scan.html").read_text(encoding="utf-8").lstrip().startswith("<!DOCTYPE html>")
assert (out / "scan.md").read_text(encoding="utf-8").startswith("# VibeCheck Fix Bundle")
print("validated %d findings and %d SARIF rules" % (len(scan["findings"]), len(run["tool"]["driver"]["rules"])))
' "$TMP_DIR"

echo "== release verification complete =="
if [ -n "$(git status --porcelain)" ]; then
  echo "warning: the working tree is not clean" >&2
fi
