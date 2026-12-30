# Launch & Distribution Hardening Plan (release/launch-prep)

## Context

Branch `release/launch-prep` from `main` (post-v2.2.1 gap closure). Goal: prepare
`MaxwithU19/vibecheck` for a public launch without pushing anything.

## Baseline audit

- `pyproject.toml` version `2.2.0`; `__version__` `2.2.0`; CHANGELOG already has a `2.2.1`
  section → align every surface to **2.2.1** (and tag `v2.2.1` when ready).
- Workflows: only `.github/workflows/vibecheck-example.yml` exists.
- `git grep xerxes0001` → 2 hits: `src/vibecheck/export/sarif.py` (live → update) and
  `docs/v2-vs-v1-report.md` (historical → leave, documented).
- PyPI availability (GET): `vibecheck` **200**, `vibecheck-scan` **200** (taken);
  `vibecheck-cli`, `vibecheck-sec`, `vibecheck-audit`, `vibecheck-guard`,
  `vibecheck-code`, `py-vibecheck` → **404** (free).
- README quickstart uses bare `uvx vibecheck` / `pipx install vibecheck` (collides with
  unrelated PyPI `vibecheck`) → switch to install-from-GitHub until a name is published.

## Work items

1. Version alignment to `2.2.1` (pyproject, __init__, README title, tests, CHANGELOG).
2. `[project.urls]` (Homepage, Repository, Issues, Changelog, Demo).
3. Repo URL updates: sarif.py, README, docs, install snippets; historical report untouched.
4. GitHub Pages: `docs/.nojekyll`, `docs/index.html`, `.github/workflows/pages.yml`;
   README demo links → `https://maxwithu19.github.io/vibecheck/demo/...`.
5. Cosmetic `static/app.js` role label ("Service module." → "Browser client script.") with
   a regression test; regenerate the three demos + interview markdown.
6. Playwright screenshots: `docs/assets/demo-{report,map,brief}.png` (2x, 1280×800) +
   README preview grid.
7. Release workflow `.github/workflows/release.yml` (verify, build-and-smoke, gated PyPI
   trusted publish, GHCR, GitHub release).
8. Isolated wheel smoke test locally; YAML validation; full test/ruff verification;
   independent two-stage review.

## Guardrails

- No pushes, tags, PyPI uploads or GHCR pushes.
- Keep `[project.scripts] vibecheck = "vibecheck.cli:main"`.
- Grep gate: no hardcoded secrets; `${{ secrets.GITHUB_TOKEN }}` / OIDC only.
