# Launch Preparation Review

**Branch:** `release/launch-prep`

**Initial review commit:** `5d6713c` (base `a40cf4f`)

**Round 2 fix commit:** `de54139`

**Review date:** 2026-12-28

**Final verdict:** **LAUNCH READY: yes**

## Summary

The package version, repository metadata, GitHub Pages site, install instructions, demo
assets, and release job structure are largely aligned with the launch directive. The
requested test, lint, YAML, link, screenshot, and browser checks pass.

The initial review found three issues: the release workflow's dry-run input did not prevent
publishing when manually dispatched on a tag; the version alignment missed the release
verification script and `uv.lock`; and the Pages landing page could not restore a saved
light theme. All three were fixed in `de54139` and verified in round 2. No open findings
remain.

## Verdicts

| Stage | Round 1 | Round 2 | Notes |
|---|---|---|---|
| Stage 1 — spec compliance | **FAIL** | **PASS** | Dry-run publishing safety and complete 2.2.1 alignment are verified. |
| Stage 2 — quality and security | **FAIL** | **PASS** | The release-safety and Pages UI defects are resolved with no regressions. |

## Findings

### 1. High — Dry-run can still publish when dispatched on a tag

**Status:** Resolved in `de54139`.

**Files:** `.github/workflows/release.yml:9-12`, `.github/workflows/release.yml:102`,
`.github/workflows/release.yml:122`, `.github/workflows/release.yml:157`

The workflow declares a boolean `dry_run` input whose description promises “never
publishes,” but no job references `inputs.dry_run`. All three publishing jobs are guarded
only by `startsWith(github.ref, 'refs/tags/v')`. A `workflow_dispatch` run can target a tag;
in that case, even the default `dry_run: true` still allows PyPI (when the repository
variable is enabled), GHCR, and GitHub Release publication.

**Required fix:** Restrict publishing to tag-push events, for example
`github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')`, or explicitly require
`!inputs.dry_run` for workflow-dispatch publishing. Apply the guard to all three publish
jobs.

### 2. Medium — 2.2.1 version alignment is incomplete

**Status:** Resolved in `de54139`.

**Files:** `scripts/verify-v22-release.sh:35-37`, `uv.lock:138`

`pyproject.toml`, `vibecheck.__version__`, tests, README, and generated metadata use
`2.2.1`, but `scripts/verify-v22-release.sh` still asserts `2.2.0`, and `uv.lock` still
records the editable project at `2.2.0`. Running `uv lock --check` fails with “The lockfile
at `uv.lock` needs to be updated.” The release acceptance script will also fail at its
version check if invoked.

**Required fix:** Regenerate `uv.lock` with `uv lock` and update the release verification
script to assert `2.2.1`.

### 3. Low — Saved light theme is restored as dark

**Status:** Resolved in `de54139`.

**File:** `docs/index.html:74`

The theme initializer relies on operator precedence in:

```js
apply(stored || (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) ? "dark" : "light");
```

Any stored string is truthy, so `localStorage.setItem("vibecheck-launch-theme", "light")`
renders the page in dark mode after reload. Playwright reproduced this behavior: stored
value `light`, rendered `data-theme="dark"`.

**Required fix:** Branch on the stored value first, or normalize it to an explicit
dark/light boolean before applying the theme.

## Stage 1 — Specification compliance

| Requirement | Result | Evidence |
|---|---|---|
| Version 2.2.1 everywhere | **PASS** | Core surfaces, `scripts/verify-v22-release.sh`, and `uv.lock` now use 2.2.1; `uv lock --check` passes. |
| `[project.urls]` | **PASS** | Homepage, Repository, Issues, Changelog, and Demo are present in `pyproject.toml:28-32`. |
| No live `xerxes0001` references | **PASS** | `git grep` finds the historical report and the baseline-audit note in `docs/plans/launch-prep-plan.md`; no active URL or metadata uses the old owner. |
| GitHub Pages workflow | **PASS** | `pages.yml` configures, uploads `docs`, and deploys with `main`, `docs/**`, and `workflow_dispatch`; `.nojekyll` and `docs/index.html` exist. |
| Install-from-GitHub quickstart | **PASS** | Current instructions use `uvx --from git+...` and `pipx install git+...`; no live bare-install instructions remain. |
| Demo links and screenshots | **PASS** | README/demo links target GitHub Pages and local targets exist; all three PNGs are 2560×1600 and 200–276 KB. |
| Role label fix and regression test | **PASS** | `static/app.js` is labelled “Browser client script” in source, generated map/brief demo, and regression test. |
| Release jobs and safety | **PASS** | Jobs, OIDC, `GITHUB_TOKEN`, tag/version verification, and PyPI variable gating are present; publishing is restricted to tag-push events. |

## Round 1 live verification

- `python3 -m pytest tests -q`: **1275 passed, 1 skipped**.
- `ruff check src tests`: **All checks passed**.
- `yaml.safe_load` for `pages.yml` and `release.yml`: **both parsed successfully**.
- `git grep -n xerxes0001`: historical report and baseline-audit note only; **no live URL**.
- `uv lock --check`: **failed — lockfile requires update**.
- `git diff --check`: **clean**.
- Changed Markdown local-link scan: **no missing local targets**.
- Playwright on `docs/index.html`:
  - 1440 px: HTTP 200, 0 console/page errors, 0 failed requests, no horizontal overflow.
  - 390 px: HTTP 200, 0 console/page errors, 0 failed requests, no horizontal overflow.
  - Theme persistence: stored light preference reloads as dark (finding 3).

## Round 2 verification

**Fix commit:** `de54139`

- **Finding 1 resolved:** The tag/version check and all three publishing jobs now require
  `github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')`. A manual
  `workflow_dispatch`, including on a tag, cannot publish.
- **Finding 2 resolved:** `uv.lock` and `scripts/verify-v22-release.sh` now use `2.2.1`.
  `uv lock --check` completes successfully.
- **Finding 3 resolved:** Theme initialization now branches on the stored value. Playwright
  verified `light` restores light and `dark` restores dark; an invalid stored value falls
  back to the system preference.
- `python3 -m pytest tests -q`: **1275 passed, 1 skipped**.
- `ruff check src tests`: **All checks passed**.
- `yaml.safe_load` for both workflows: **passed**.
- Playwright at 1440 px and 390 px: **0 console/page/request errors and no overflow**.
- Fix diff review: **no new issues found**.

## Conclusion

**LAUNCH READY: yes**

All three prior findings are resolved and verified. No open launch blockers remain.
