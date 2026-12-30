# CI and GitHub Actions

VibeCheck provides a composite GitHub Action in `action.yml` and a complete pull-request
example in `.github/workflows/vibecheck-example.yml`. All output files are written outside the
checked-out repository, using `$RUNNER_TEMP` / `${{ runner.temp }}`, so scanning a repository
never dirties the target tree.

## Action inputs

| Input | Default | Purpose |
| --- | --- | --- |
| `path` | `.` | Local file or directory to scan. |
| `offline` | `true` | Disable outbound package registry lookups. |
| `fail-on` | `fix_now` | Lowest severity that fails the job (`fix_now`, `fix_soon`, `minor`, `none`). |
| `sarif` | `$RUNNER_TEMP/vibecheck.sarif` | Outside-repo SARIF 2.1.0 output path. |
| `report` | `$RUNNER_TEMP/vibecheck-report.html` | Outside-repo HTML report output path. |

Outputs: `exit-code`, `sarif`, and `report`. The action preserves the CLI's deterministic exit
code: `0` means the threshold passed, `1` means the threshold was exceeded or anti-cheat was
triggered, and `2` means an operational or configuration error.

## Example workflow

The example workflow runs on pull requests and pushes to `main`, scans the repository offline,
uploads SARIF to GitHub code scanning, uploads the HTML report and PR comment as artifacts,
and posts the rendered Markdown summary with `gh pr comment`.

```yaml
- name: Run VibeCheck
  uses: ./
  with:
    path: .
    offline: "true"
    fail-on: fix_now
    sarif: ${{ runner.temp }}/vibecheck.sarif
    report: ${{ runner.temp }}/vibecheck-report.html
```

For code scanning, use `github/codeql-action/upload-sarif@v3` with
`sarif_file: ${{ runner.temp }}/vibecheck.sarif`. The action also uploads SARIF and HTML
artifacts directly with `actions/upload-artifact@v4`.

## CLI and exit codes

Use the CLI directly when you need explicit paths or additional exports:

```bash
vibecheck scan . --offline --fail-on fix_now \
  --sarif "$RUNNER_TEMP/vibecheck.sarif" \
  --json "$RUNNER_TEMP/vibecheck.json" \
  --prompt-bundle "$RUNNER_TEMP/vibecheck-prompt.md" \
  --out "$RUNNER_TEMP/vibecheck-report.html"
```

- `0` — scan completed and no finding met the `--fail-on` threshold.
- `1` — the `--fail-on` threshold was met, or verification detected anti-cheat evidence.
- `2` — invalid configuration, missing target, unsafe output path, or another operational error.

`--fail-on none` never fails on findings, but verification with triggered anti-cheat still
returns `1`. `--sarif` emits deterministic SARIF 2.1.0; `--prompt-bundle` emits the
dependency-ordered agent fix bundle; `--json` emits the canonical v2 report object.

## Pull request comments

Render the Markdown summary with the public exporter, then post it with the GitHub CLI:

```bash
vibecheck scan . --offline --fail-on none --json "$RUNNER_TEMP/vibecheck.json"
python3 - "$RUNNER_TEMP/vibecheck.json" "$RUNNER_TEMP/vibecheck-comment.md" <<'PY'
import json
import sys
from pathlib import Path

from vibecheck.export.markdown import render_pr_comment
from vibecheck.models import scan_report_from_dict

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
Path(sys.argv[2]).write_text(
    render_pr_comment(scan_report_from_dict(payload)), encoding="utf-8"
)
PY
gh pr comment "$PR_NUMBER" --body-file "$RUNNER_TEMP/vibecheck-comment.md"
```

The comment includes the deploy readiness banner, scan completeness, severity totals, escaped
finding titles and paths, and redacted snippets. It contains no raw secret values. The full
workflow in `.github/workflows/vibecheck-example.yml` wires this together with
`github/codeql-action/upload-sarif@v3` and `actions/upload-artifact@v4`.

## Offline and local use

The action defaults to `offline: "true"` for reproducible CI runs. Pass `offline: "false"` only
when you want package-intelligence registry lookups. The MCP server (see
[`docs/mcp.md`](mcp.md)) can be used alongside CI by agents that need structured scan results
through stdio.
