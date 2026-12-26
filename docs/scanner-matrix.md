# VibeCheck scanner matrix (Phase 3 status)

Status as of 2026-12-26. This page documents the scanner pins, the safe
invocation VibeCheck uses, and what is still pending in later phases. It does
not claim that a scanner has run live unless that was actually verified here.

## Tool matrix

| Tool | Pinned version | Phase status | Language / target | Scan-time network | Offline behaviour |
|---|---|---|---|---|---|
| Ruff | `0.17.8` | Phase 2: implemented Python scanner, pinned in `requirements-tools.txt` | Python `.py` files | No | Runs locally |
| Bandit | `1.9.4` | Phase 2: implemented Python scanner, pinned in `requirements-tools.txt` | Python `.py` files | No | Runs locally |
| pip-audit | `2.10.1` | Phase 2: implemented Python scanner, pinned in `requirements-tools.txt` | Python `pylock.toml` or exact-pinned `requirements.txt` | Yes (package name + version to PyPI/OSV) | Skipped with reason `offline` |
| ESLint | `10.17.0` (harness, with `@eslint/js` 10.0.1, `@typescript-eslint/parser` 8.77.0, `globals` 17.15.1, TypeScript in `>=4.8.4 <6.1.0`) | Phase 5: pending, not installed by Phase 3 | JavaScript / TypeScript | No after harness install | Runs locally once installed |
| npm audit | npm `11.19.0` tested (npm `12.x` untested; Node `^20.19 \|\| ^22.13 \|\| >=24`, tested on Node `24.x (v24.21.0)`) | Phase 5: pending, not installed by Phase 3 | JavaScript / TypeScript lockfile | Yes (dependency metadata to the npm registry) | Skipped with reason `offline` |
| Semgrep | `1.190.0` | Phase 3: bundled local rules, staged-copy runner, catalog and tests implemented; **live scan not verified locally** (Semgrep is not installed here and is deferred to CI/Windows) | Python / JavaScript / TypeScript local rules | No with bundled local rules and telemetry off | Runs locally once installed |
| Gitleaks | `8.30.1` (standalone binary, not pip) | Phase 3: bundled curated rules, staged-copy runner, catalog and tests implemented; **config live-verified locally** on linux_arm64 on 2026-12-26 | Staged filtered copy of project files | No | Runs locally once installed |

Version pins for future phases come from `src/vibecheck/tools.py`; they are
listed here for planning only. Phase 3 does not install or invoke ESLint,
npm audit, or the Phase 6 own checks, and reports their checks as skipped or
not needed with an honest reason.

## Shared safety rules

- Never execute, import, build, or install the scanned project. Scans never
  modify the scanned folder.
- All subprocesses go through `vibecheck.proc.run` with argv lists only
  (`shell=False`), absolute resolved executable paths, and a time limit.
  Executables inside the scanned root and `.cmd`/`.bat` shims are rejected.
- Python tools prefer the same-venv `[sys.executable, "-I", "-m", MODULE]`
  form with a neutral working directory and scrubbed environment. Console
  fallback is used only when the module is unavailable, with an absolute path
  outside the project on a scrubbed `PATH`.
- Each scan gets a temporary sandbox outside the project for caches, temp
  files, and raw scanner reports. Raw output is never logged; source snippets
  come only from read-only project reads masked by `vibecheck.masking`.
- Never load project configuration or ignore files: Ruff uses `--isolated`,
  Bandit uses the bundled `rules/bandit.ini`, Gitleaks and Semgrep use their
  bundled configs on filtered staged copies, and project ignore/config files
  are excluded from staging.
- Gitleaks and Semgrep scan a filtered copy-only stage outside the project:
  no symlinks, VCS directories, dependency/build/cache directories, or
  project scanner config/ignore files; caps are 2000 files, 100 MiB total,
  and 5 MiB per file. Stage and reports are cleaned up in `finally`.
- Secret masking is applied to snippets, text, and paths. It redacts AWS
  access key IDs, GitHub classic and fine-grained tokens, Slack tokens,
  Stripe secret/restricted keys, Google API keys, PEM private-key blocks and
  headers, `sk-` API keys, URL credentials, secret-looking quoted
  assignments/dict keys/keyword arguments, and uppercase `NAME=value`
  environment assignments. Path masking also handles `/` and `\` path
  delimiters and filenames. Line masking strips controls and caps output
  (default 200 characters).
- No telemetry or update checks. Missing tools, timeouts, malformed output,
  and non-empty tool error lists are reported as skipped or failed, never as
  clean.

## Safe invocation

### Ruff 0.17.8

Selected codes:
`F401,F811,F821,F822,F823,F841,F601,F602,F631,F632,F633,F701,F702,F704,F706,F722,F901`
(plus `invalid-syntax` for the catalog coverage check).

```text
<ruff-abs> check --isolated --no-cache --cache-dir <sandbox>/ruff-cache \
  --no-respect-gitignore \
  --select F401,F811,F821,F822,F823,F841,F601,F602,F631,F632,F633,F701,F702,F704,F706,F722,F901 \
  --output-format json -- <project-root>
```

- Run from the sandbox with a scrubbed environment; timeout 60 seconds.
- Parse JSON on exit 0 or 1. Discard `fix` content; use only rule code,
  message metadata where needed, path, and line location.
- Snippets are read and masked by VibeCheck, not copied from tool output.
- Missing tool -> skipped (`tool_missing`); no Python files -> not applicable
  (`no_python_files`); other failures -> failed, never clean.

### Bandit 1.9.4

Bundled config `src/vibecheck/rules/bandit.ini` contains exactly `[bandit]`
with a trailing newline, preventing Bandit from walking the project for
`.bandit` files.

Selected tests:
`B102,B103,B104,B105,B106,B107,B108,B110,B112,B301,B302,B303,B307,B311,B314,B501,B601,B602,B605,B607,B608,B611,B701`

```text
<sys.executable> -I -m bandit -r <project-root> \
  -x .git,.svn,.hg,.venv,venv,node_modules,dist,build,.tox,.eggs,__pycache__,*.egg \
  -f json -o <sandbox>/bandit.json -n 0 \
  --ini <bundle>/bandit.ini --ignore-nosec -t <selected-tests>
```

- Run from the sandbox with a scrubbed environment; timeout 60 seconds.
- Read and delete the bounded JSON report; discard the `code` field.
- Exit 0 or 1 with valid JSON and empty `errors` is `ran`; non-empty `errors`,
  malformed output, timeout, or other exits mark the check failed/partial.

### pip-audit 2.10.1

Always offline-skip first (`--offline`) without resolving or spawning the
tool. Never pass `--fix`, `--local`, `--path`, a project directory without
`--locked`, or project index/config data. Never install or resolve packages.

Safe mode A: root `pylock.toml` passes strict preflight (regular file, valid
TOML lock schema, no VCS/path/editable/archive entries, only PyPI-hosted
wheels/sdists) and is copied byte-for-byte into the sandbox:

```text
<sys.executable> -I -m pip_audit --locked <sandbox>/pylockdir \
  --format json --progress-spinner off --timeout 15 \
  --cache-dir <sandbox>/pip-audit-cache
```

Safe mode B: root `requirements.txt` consists only of exact `name==version`
pins after strict preflight; VibeCheck writes a clean pins file in the sandbox:

```text
<sys.executable> -I -m pip_audit -r <sandbox>/pins.txt \
  --no-deps --disable-pip --format json --progress-spinner off \
  --timeout 15 --cache-dir <sandbox>/pip-audit-cache
```

- Run from the sandbox with a scrubbed environment and no input prompts;
  timeout 90 seconds.
- Parse JSON strictly and require a `dependencies` list. Any `skip_reason`,
  malformed entry, timeout, or missing/invalid JSON marks the check failed
  or incomplete, never clean.
- Only package name, version, vulnerability IDs, and fixed versions are kept
  for the finding metadata; tool `description` text is discarded.
- Any unsafe/unsupported manifest entry -> skipped
  (`unsafe_or_unsupported_entry`); only `pyproject.toml` -> skipped
  (`unsupported_manifest`); no manifest -> skipped (`no_manifest`).

### Gitleaks 8.30.1

Bundled curated config `src/vibecheck/rules/gitleaks.toml` contains exactly
six standalone rules (AWS access key, GitHub token, Slack token, Stripe key,
Google API key, PEM private key block). It has **no** `[extend]`,
`useDefault = true`, allowlists, or project paths. Project
`.gitleaks.toml`/`.gitleaksignore` files are excluded from staging, and an
empty trusted ignore directory is created inside the sandbox.

```text
<gitleaks-abs> dir <sandbox>/stage-gitleaks \
  --config <bundle>/rules/gitleaks.toml \
  --report-format json --report-path <sandbox>/gitleaks.json \
  --redact=100 --ignore-gitleaks-allow \
  --gitleaks-ignore-path <sandbox>/empty-gitleaks-ignore \
  --no-banner --no-color --max-target-megabytes 10 --timeout 60
```

- Run from the sandbox with a scrubbed environment (no `GITLEAKS_*`
  variables forwarded); timeout 90 seconds.
- The staged copy is created read-only from the project with the shared
  staging filters and caps; stage and report are removed in `finally`.
- Read the report bounded (20 MiB max, regular non-symlink file) and parse
  only the JSON array. Keep `RuleID`, mapped project-relative file, and
  start/end line; discard `Match`, `Secret`, `Description`, tags, entropy,
  paths, and all other raw fields. Snippets come only from masked
  VibeCheck reads of the original project.
- Exit 1 with a valid non-empty report is `ran`; exit 1 with an empty report
  is `failed` (`unexpected_exit`, never clean); malformed entries mark the
  check `failed`/`malformed_output` while keeping valid parsed findings;
  missing report/missing tool/timeout mark skipped or failed with safe fixed
  reasons.
- **Local live verification (2026-12-26, linux_arm64):** all six bundled
  rules matched synthetic runtime-assembled fake values in temporary files
  outside the project, and a `--redact=100` report contained redacted
  `Match`/`Secret` fields (`REDACTED`) with none of the fake values present
  in the report or tool output. Temporary files were removed. Windows and
  CI live runs are not verified here.

### Semgrep 1.190.0

Bundled local rule file `src/vibecheck/rules/semgrep/vibecheck.yml` contains
exactly six ERROR-severity rules: Python `requests` `verify=False`, JS/TS
`innerHTML` assignment, Python SQL string building passed to `execute`,
JS/TS `eval`, JS/TS `child_process.exec`/`exec` with template interpolation,
and Python `subprocess` with `shell=True`. Every rule message is fixed plain
text and metadata categories match the catalog. Only `semgrep scan` with the
bundled local config is used — never `ci`, `--config auto`, or registry
rules. Project `.semgrep.yml`/`.semgrepignore` files are excluded from
staging.

```text
<python-prefix> scan --config <bundle>/rules/semgrep/vibecheck.yml \
  --json --error --metrics=off --disable-version-check \
  --no-git-ignore --disable-nosem --x-ignore-semigrepignore-files \
  --no-autofix --exclude .git --exclude node_modules --exclude .venv \
  --exclude venv --exclude dist --exclude build --timeout 15 .
```

- Run from the staged copy root with a scrubbed environment plus
  `SEMGREP_SEND_METRICS=off` and `SEMGREP_ENABLE_VERSION_CHECK=0`; timeout
  120 seconds. External `SEMGREP_*` variables are not forwarded.
- No Python or JavaScript/TypeScript files -> `not_applicable` with reason
  `no_python_or_javascript_files`; missing tool -> skipped (`tool_missing`);
  never claim clean.
- Parse stdout JSON strictly; discard `extra.lines`, `extra.message`,
  `metavars`, `fix`, and other raw fields. Keep only safe rule IDs,
  staged path mapped back to the project-relative path, and line range;
  snippets come only from masked VibeCheck reads.
- Non-empty `errors` or malformed entries mark the check `failed` while
  keeping valid findings; exit 1 with zero results is failed
  (`unexpected_exit`, never clean).
- **Not verified live locally:** Semgrep 1.190.0 is not installed in this
  environment and was not installed (disk/phone constraints). The bundled
  YAML, catalog coverage, structural pattern checks for the sample SQL and
  `verify=False` shapes, and runner unit tests are covered by automated
  tests, but a real `semgrep scan` run remains deferred to CI/Windows.

## Pending later phases

- **Phase 4 (not yet implemented):** HTML report, glossary, final output-path
  UX, and rule-coverage scripts.
- **Phase 5 (not yet implemented):** ESLint `10.17.0` through the bundled
  Node harness and npm audit lockfile-only staging. Phases 2–3 report these
  checks with explicit pending reasons and never claim they passed.
- **Phase 6 (not yet implemented):** the nine own checks and their rule
  families.
- **Phase 7 (not yet implemented):** optional local Ollama explanation
  rewrites.
- **Windows/CI evidence:** not verified in this local phone environment;
  live Semgrep and full cross-platform runs remain pending CI/Windows.
