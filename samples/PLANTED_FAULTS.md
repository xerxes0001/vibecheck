# VibeCheck planted faults and fake-value register

> **Safety warning:** every sample under `samples/` is a deliberately insecure
> test fixture. All keys, passwords, tokens, and `.env` values are **fake** and
> were never real credentials. **Never deploy, install or run any sample code.**
> VibeCheck only reads samples statically. The repo-local `.gitignore` exception
> `!samples/**/.env` exists only so the fake sample `.env` files can be committed.

This file is the authoritative human register for planted faults and fake
values. Machine-readable expectations for tests live in `tests/expected/*.json`;
if they differ, the frozen phase contract and `tests/expected/` are authoritative
for tests, and this register is updated to match.

## Fake-value inventory

| Alias | Fake value | Location | Why it is safe | Expected detections |
|---|---|---|---|---|
| FS-AWS | `AKIAVIBETESTFAKE0001` | `samples/python-buggy/app.py` (`AWS_ACCESS_KEY_ID`, fault PY-01) | Invented, never issued; not a documentation example key | Gitleaks `gitleaks/vibecheck-aws-access-token` (Phase 3) + `own/VC005` (Phase 6), merged and masked |
| FS-PW | `vibecheck-demo-password-123` | `samples/python-buggy/app.py` (`DB_PASSWORD`, fault PY-02) | Fake demo password; no real account or service uses it | Bandit `bandit/B105` (Phase 2, masked) + `own/VC005` (Phase 6), merged. Curated Phase 3 Gitleaks rules cover vendor token shapes and PEM blocks only, so they do not match this demo password; it is still masked in snippets and outputs |
| FS-ENV | `xxxxxxxx` | `samples/python-buggy/.env` (`SMTP_PASSWORD`; later `samples/js-buggy/.env` `ANALYTICS_KEY`) | Deliberately low-entropy dummy value; `.env` content is never read by own check C8 | Not a secret finding. The fault is the unignored `.env` (PY-14 / future JS-12). `SMTP_PASSWORD` also drives C7 (PY-08) because `.env.example` omits it |
| FS-GH (placeholder) | Reserved for `samples/js-buggy/server.js` (JS-01), added in Phase 5: one contiguous `ghp_` fake token with a 36-character synthetic suffix | Future `samples/js-buggy/server.js` | Never issued; shape-valid only for rule testing. Record the exact fake literal here when the JS sample is added | Gitleaks `gitleaks/vibecheck-github-pat` (Phase 5) + `own/VC005` (Phase 6), merged and masked |

Values such as `changeme`, `your_api_key_here`, `password`, `example`, `dummy`,
`placeholder`, `test`, empty strings, and `{{ ... }}` templates are **not**
secrets and are excluded from secret rules. Fake secrets may appear only under
`samples/` and `tests/fixtures/`, never in VibeCheck source or docs outside this
register.

## Python sample faults (`samples/python-buggy`, PY-01..PY-14)

Phases: 2 = Python scanners (Ruff/Bandit/pip-audit), 3 = secrets (Gitleaks +
Semgrep merge), 6 = own checks. Markers are `# PLANTED: PY-xx` comments except
PY-14, whose fault is the existence of `.env` and is located at line 1.
Priorities: `fix_now`, `fix_soon`, `minor`; confidence: `high`, `possible`.

| ID | File / marker | Planted fault | Category / check | Expected rule ID(s) | Priority / confidence | Caught by phase(s) |
|---|---|---|---|---|---|---|
| PY-01 | `app.py` `# PLANTED: PY-01` | Fake AWS-style API key hardcoded in `AWS_ACCESS_KEY_ID` | secret / C5 | `gitleaks/vibecheck-aws-access-token`, `own/VC005` (one merged finding, masked) | fix_now / high | 3 (Gitleaks), 6 (merge with own check) |
| PY-02 | `app.py` `# PLANTED: PY-02` | Hardcoded password literal in `DB_PASSWORD` | secret / C5 | `bandit/B105`, `own/VC005` (one merged finding, masked) | fix_now / possible in Phase 2 (Bandit MEDIUM lowered); fix_now / high after VC005 merges in Phase 6 | 2 (Bandit B105), 6 (merge with own check) |
| PY-03 | `app.py` `# PLANTED: PY-03` | `import yaml` for an undeclared package (`requirements.txt` declares `requests` only) | undeclared import / C1 | `own/VC001` | fix_soon / high | 6 |
| PY-04 | `app.py` `# PLANTED: PY-04` | SQL query built by concatenating `username` directly inside `cursor.execute(...)` | SQL injection / Bandit + Semgrep | `bandit/B608`, `semgrep/vibecheck-sql-string-building` (one merged finding) | fix_now / possible in Phase 2 (Bandit MEDIUM lowered); fix_now / high after Semgrep merges in Phase 3 | 2 (Bandit B608), 3 (bundled Semgrep rule added; merge keeps one finding) |
| PY-05 | `app.py` `# PLANTED: PY-05` | `except Exception: pass` silently swallows errors | swallowed error / C4 | `bandit/B110`, `own/VC004` (one merged finding) | fix_soon / high | 2 (Bandit B110), 6 (merge with own check) |
| PY-06 | `requirements.txt` `# PLANTED: PY-06` | Vulnerable dependency pin `requests==2.19.0` | vulnerable dependency / pip-audit | `pip-audit/vulnerable-dependency` (package `requests`, pin line) | fix_soon / high | 2 (online only; offline run skips pip-audit with reason `offline`) |
| PY-07 | `app.py` `# PLANTED: PY-07` | Leftover `# TODO:` comment in `notify_admin` | placeholder / C3 | `own/VC003-placeholder` | minor / high | 6 |
| PY-08 | `app.py` `# PLANTED: PY-08` | `os.environ.get("SMTP_PASSWORD")` read, key missing from `.env.example` | env documentation / C7 | `own/VC007` | fix_soon / high | 6 |
| PY-09 | `settings.py` `# PLANTED: PY-09` | `DEBUG = True` | debug mode / C9 | `own/VC009` | fix_now / high | 6 |
| PY-10 | `app.py` `# PLANTED: PY-10` | Undefined name `activ_users` in `count_active` | undefined name / Ruff | `ruff/F821` | fix_now / high | 2 |
| PY-11 | `app.py` `# PLANTED: PY-11` | Unused `import sys` | tidiness / Ruff | `ruff/F401` | minor / high | 2 |
| PY-12 | `app.py` `# PLANTED: PY-12` | `requests.get(url, verify=False, timeout=5)` disables TLS certificate verification | TLS verification / Bandit + Semgrep | `bandit/B501`, `semgrep/vibecheck-py-verify-false` (one merged finding) | fix_now / high | 2 (Bandit B501 already catches it early), 3 (bundled Semgrep rule added; merge keeps one finding) |
| PY-13 | `app.py` `# PLANTED: PY-13` | `send_welcome_email(address) -> bool` body is only `pass` | stub / C3 | `own/VC003-stub` | fix_soon / possible | 6 |
| PY-14 | `.env` (line 1; no in-file marker, located via `locate.file_line = 1`) | `.env` exists but sample `.gitignore` omits `.env` | env not gitignored / C8 | `own/VC008` | fix_now / high | 6 |

Notes:

- PY-12 is caught **early in Phase 2** by Bandit `bandit/B501`; Phase 3 adds the
  bundled Semgrep rule `semgrep/vibecheck-py-verify-false` at the same location
  and the merge keeps a single finding.
- PY-04 is caught in Phase 2 by Bandit `bandit/B608` with MEDIUM confidence,
  which merge lowers to `possible`; Phase 3 adds the bundled Semgrep rule
  `semgrep/vibecheck-sql-string-building` at the same line, and merging the two
  sources yields one `fix_now`/`high` finding.
- PY-01 is caught in Phase 3 by curated Gitleaks rule
  `gitleaks/vibecheck-aws-access-token`; `own/VC005` merges at the same location
  in Phase 6. The raw fake key is masked in every output.
- PY-14 priority is **fix_now** per the authoritative `PLAN.md` (`VC008` fix-now
  decision); older wording in t3 said fix_soon.
- The installed Bandit 1.9.4 reports `B105` as severity LOW / confidence MEDIUM
  and `B608` as MEDIUM / MEDIUM. Merge lowers non-HIGH Bandit tool confidence to
  `possible`; therefore the Phase 2 manifest expects `fix_now`/`possible` for
  PY-02 (and `high` after high-confidence own/VC005 merges in Phase 6) and for
  PY-04 (and `high` after Semgrep merges in Phase 3).
- `samples/python-buggy/.gitignore` deliberately lists only `__pycache__/`,
  `*.pyc`, and `.venv/`. `samples/clean/.gitignore` lists `.env` and is clean.

## Phase 2 live scanner expectations (Python scanners only)

With the pinned tools in `.venv` (Ruff 0.17.8, Bandit 1.9.4, pip-audit 2.10.1):

- `samples/python-buggy` — Ruff curated select: exactly `ruff/F401` (app.py
  line 6) and `ruff/F821` (app.py line 34). Bandit curated tests: exactly
  `bandit/B105` (app.py line 13), `bandit/B608` (app.py line 27),
  `bandit/B110` (app.py line 42), and `bandit/B501` (app.py line 53), all
  without parse errors. Online pip-audit: one
  `pip-audit/vulnerable-dependency` for `requests==2.19.0` at
  `requirements.txt` line 2; offline it is honestly skipped. No other findings
  are expected in Phase 2, so `known_extras` is empty.
- `samples/clean` Python part — zero findings from Ruff, Bandit, and (online)
  pip-audit on `idna==3.15` (updated from 3.10 after PYSEC-2026-215 appeared; never
  suppress a real advisory). Any finding is a false alarm.

## Phase 3 live scanner expectations

- **Gitleaks 8.30.1** (local standalone binary, verified locally on
  `samples/python-buggy` and `samples/clean`):
  - `samples/python-buggy` offline: exactly one
    `gitleaks/vibecheck-aws-access-token` finding at `app.py` line 12 (PY-01),
    with its snippet masked; the raw fake AWS key never appears in stdout,
    stderr, JSON, or output files.
  - `samples/clean`: zero Gitleaks findings.
- **Semgrep 1.190.0 is not installed on this local host**, so its live scan gate
  is **unverified locally** and deferred to CI or another machine with Semgrep
  installed. Runner/config/catalog behavior is covered by fake-runner CORE tests
  only. When Semgrep is installed, expected bundled rules are
  `semgrep/vibecheck-sql-string-building` (PY-04) and
  `semgrep/vibecheck-py-verify-false` (PY-12); merged with Bandit at the same
  lines, each pair keeps one `fix_now`/`high` finding. Never report Semgrep as
  locally verified until its live gate actually runs.

## Later phases (not yet in this register's fault tables)

Phase 2 creates only the Python samples. Later phases add `samples/js-buggy`
(JS-01..JS-12, including the FS-GH fake GitHub token placeholder and
`js-buggy/.env`), `samples/nonexistent-deps` (ND-01, ND-02), JS/TS scanners, and
the remaining own checks. Extend this register and `tests/expected/*.json` when
those sample files are created; never add real credentials, and never run,
install, build, or deploy a sample.
