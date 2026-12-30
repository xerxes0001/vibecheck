# Wave 2E Independent Review

## Scope

- Repository: `/root/vibecheck/.worktrees/2e`
- Branch: `wave2-2e`
- Frozen range: `b4dc137..92459ee` (`92459eebd3a3af9e6d2928eb965a70a06a6f4734`)
- Review package: `/tmp/wave2-2e.diff` (5507 lines)
- Diff SHA-256: `7fd8d159698ccd62cbac3d17d9cd93ca383c18c95a725bd0e91ac82c2649619c`
- Changed files: 19 (19 additions/modifications); no applicable `AGENTS.md` or `CLAUDE.md`
- Worktree was clean before this report was written.

## Independent verification performed

- `python3 -m pytest tests -q` -> **327 passed in 2.39s**
- `ruff check` on all Wave 2E source and test files -> **passed**
- `git diff --check b4dc137..92459ee` -> **passed**
- `uv build --out-dir <temp>` -> **sdist and wheel built successfully**
- Rendered real scan, verify, and hostile fixtures to HTML; parsed the hostile HTML and verified no injected tags
- Extracted inline JavaScript and ran `node --check` -> **passed**
- Inspected the built wheel and entry point -> entry point present; rule/runner data present. Schema and typosquat files are not present in this isolated wave branch (owned by 2C/2A), so their eventual wheel inclusion remains an integration check.
- `docker build .` -> **failed**; temporary patched builds were used only to expose downstream image failures without modifying the worktree.

## Stage 1 — Spec Compliance

**Verdict: FAIL**

| Task | Result | Notes |
|---|---|---|
| 31 — Doctor | PASS | Lists seven external scanners plus npm, bounds/redacts version probes to 2 seconds, reports OS-specific install hints, concrete fallback rule IDs, configured limits, offline status, and deterministic JSON. |
| 32 — Interactive HTML | PASS with minor plan deviation | Readiness banner, filters/search, priority/file grouping, copy actions, theme toggle, verify scorecard/anti-cheat section, strict CSP, self-containment, and hostile escaping are implemented. All 8 old report assertions were migrated (`test_report_html.py` plus JSON cases in `test_report_json.py`). The explicitly named `tests/test_report_xss.py` was not created; equivalent hostile cases live in `test_report_html.py`, which follows the §8 ownership map but not the Task 32 file list. |
| 33 — Terminal and JSON | PASS | Rich `Text` output is markup-safe and strips ANSI/OSC/control bytes; summaries match models; JSON is schema-versioned, key-stable, and serializes models only. |
| 34 — Packaging, Docker, docs | FAIL | `uv build` works, metadata/extras/entry point are present, and README/CHANGELOG/architecture are comprehensive. However, the required Docker image cannot be built, even a temporarily fixed build cannot start on the declared Python 3.11 runtime, and the installed CLI reports version `0.1.0`. |

## Stage 2 — Code Quality, Security, and Maintainability

**Verdict: FAIL**

### Positive findings

- HTML data paths use `html.escape(..., quote=True)` for text/attributes, strip controls, and escape U+2028/U+2029; dynamic DOM updates use `textContent`, not `innerHTML`.
- The HTML has exactly one inline `<style>` and `<script>`, no external assets/CDNs, and a CSP with `default-src 'none'` and `connect-src 'none'`.
- Inline JavaScript passes `node --check`.
- Terminal rendering uses Rich `Text` objects, and control sequence stripping is covered by hostile tests.
- Report renderers consume the redacted model contract; fixture secrets remain masked, and doctor JSON does not expose resolved binary paths or probe errors.
- No new dead code or debug artifacts were found in the Wave 2E modules.

### Findings

#### Critical

1. **Docker build cannot install the built wheel**
   - **Location:** `Dockerfile:64-66`
   - **Confidence:** 100
   - **Evidence:** `COPY --from=builder /dist/*.whl /tmp/vibecheck.whl` renames the wheel, and `docker build .` fails at `/opt/venv/bin/pip install /tmp/vibecheck.whl` with `ERROR: vibecheck.whl is not a valid wheel filename.` The required Docker delivery is therefore not buildable.
   - **Fix:** Preserve the wheel filename, for example copy the directory (`COPY --from=builder /dist/ /tmp/dist/`) and install `/tmp/dist/vibecheck-*.whl`, then add a real `docker build` smoke test.

2. **Installed image cannot start on its declared Python 3.11 runtime**
   - **Location:** `pyproject.toml:10`, `Dockerfile:46`, `src/vibecheck/config.py:63-78`
   - **Confidence:** 100
   - **Evidence:** After temporarily correcting only the wheel filename, `docker run ... vibecheck --version` crashes before CLI startup:
     `ValueError: mutable default <class 'mappingproxy'> for field rule_overrides is not allowed: use default_factory`.
     Python 3.14 allowed this definition, but the declared Python 3.11 image rejects it.
   - **Fix:** Define `rule_overrides` with `dataclasses.field(default_factory=lambda: MappingProxyType({}))`, and run the test suite plus an import/CLI smoke test under Python 3.11. This is a Wave 1 integration defect exposed by the new Python 3.11 Docker deliverable.

#### Important

3. **Node scanner executables are broken in the runtime image**
   - **Location:** `Dockerfile:58-62`
   - **Confidence:** 100
   - **Evidence:** Copying the individual symlinks from the Node stage dereferences them into regular scripts. In the temporarily fixed image, `npm --version` fails with `Cannot find module '../lib/cli.js'`, and `eslint --version` fails with `Cannot find module '../package.json'`. Thus npm audit and ESLint cannot run, and `npx` is affected by the same copy pattern.
   - **Fix:** Preserve the symlinks or recreate correct links after copying `/usr/local/lib/node_modules`; add build/runtime smoke checks for `npm --version`, `npx --version`, and `eslint --version`.

4. **Docker hides incompatible core dependency versions**
   - **Location:** `Dockerfile:27-31`, `Dockerfile:66`
   - **Confidence:** 100
   - **Evidence:** The scanner stage resolves `click 8.5.1` and `rich 13.5.3`, while the wheel declares exact requirements `click==8.1.8` and `rich==13.9.4`. Because the wheel is installed with `--no-deps`, the image contains versions that fail `pip check`. Installing the wheel normally also fails dependency consistency because `semgrep==1.97.0` requires `rich~=13.5.2`.
   - **Fix:** Isolate Semgrep from the VibeCheck virtualenv (or select a Semgrep/Rich pair whose constraints overlap), install VibeCheck with its declared dependencies, and make `pip check` part of the Docker build.

5. **Installed CLI reports the old version**
   - **Location:** `src/vibecheck/__init__.py:3` (compared with `pyproject.toml:7`)
   - **Confidence:** 100
   - **Evidence:** The built wheel is metadata version `2.0.0`, but `vibecheck --version` prints `vibecheck, version 0.1.0` because the CLI imports `vibecheck.__version__`.
   - **Fix:** Set `__version__ = "2.0.0"` or derive the version from installed package metadata, and add a packaging test that invokes the installed CLI's `--version`.

#### Minor

6. **Packaging tests do not execute the built distribution or Docker image**
   - **Location:** `tests/test_packaging.py:134-165`
   - **Confidence:** 95
   - **Evidence:** The Docker assertions only search text in the Dockerfile. They pass despite the broken wheel rename, broken Node executables, dependency mismatch, and Python 3.11 startup crash.
   - **Fix:** Add a build-and-smoke test (CI-compatible) that builds the wheel/image, runs `pip check`, executes `vibecheck --version`, and verifies the key scanner commands.

7. **Gitleaks release tarball is downloaded without integrity verification**
   - **Location:** `Dockerfile:17-20`
   - **Confidence:** 90
   - **Evidence:** The release is version-pinned, but `curl` trusts the remote archive without verifying a published SHA-256 checksum.
   - **Fix:** Bundle the expected SHA-256 for each supported architecture and verify the downloaded archive before extraction.

8. **Task 32's named XSS test file is absent**
   - **Location:** `tests/test_report_html.py` (expected `tests/test_report_xss.py`)
   - **Confidence:** 100
   - **Evidence:** The implementation-plan file list calls for `tests/test_report_xss.py`; the hostile test cases were instead added to `tests/test_report_html.py`. This matches the §8 file-ownership list but is a literal Task 32 file-list deviation.
   - **Fix:** Clarify the plan or add the named test file only if §8 ownership is amended; duplicate coverage is not otherwise necessary.

## Final Verdict

**MERGE BLOCKED: yes**

The renderer implementations, doctor module, and standard Python package build are strong, but the required Docker deliverable is nonfunctional and the declared Python 3.11 support fails at startup. The Python 3.11 configuration defect must be routed to the Wave 1 owner before Wave 2E can merge.

## Round 2 re-review

### Scoped change set

- Baseline: `92459ee`
- Implementation: `b47d01ff0e1e863ef4fb2fd7ad4d805abc2204ec`
- Changed paths: `CHANGELOG.md`, `Dockerfile`, `docs/architecture.md`, `tests/test_packaging.py`
- Round-2 diff SHA-256: `eadfaffee983866f0370b80356d5b6ad381792dae1e9579368df54ac49c55267`
- No applicable `AGENTS.md` or `CLAUDE.md`; no code changes were made during review.

### Round-2 verification

- `python3 -m pytest tests -q` -> **333 passed, 1 skipped in 3.77s**
- `uv build --out-dir <temp>` -> **sdist and wheel built successfully**
- `docker build -t vibecheck-wave2-2e-round2 .` -> **successful**
- Container smoke check:
  - runtime UID `1001` (non-root)
  - `/opt/venv/bin/pip check` -> `No broken requirements found.`
  - `/opt/semgrep-venv/bin/pip check` -> `No broken requirements found.`
  - `click 8.1.8`, `rich 13.9.4`
  - Ruff 0.8.6, Bandit 1.8.0, pip-audit 2.7.3, Semgrep 1.97.0, Gitleaks 8.21.2
  - Node 20.18.1, npm/npx 10.8.2, ESLint 9.17.0
- Gitleaks AMD64 and ARM64 hashes match the upstream `gitleaks_8.21.2_checksums.txt`; the AMD64 download passed `sha256sum -c` during the image build.
- `git diff --check 92459ee..b47d01f` and `ruff check tests/test_packaging.py` -> **passed**.

### Per-finding status

| Original finding | Status | Round-2 evidence |
|---|---|---|
| 1. Critical — Docker wheel filename rejected | **Fixed** | `Dockerfile:76-82` copies `/dist/` and installs `/tmp/dist/vibecheck-*.whl`; `docker build` now succeeds and the wheel installs. |
| 2. Critical — Python 3.11 `MappingProxyType` default crash | **Open — Wave 1 integration seam** | `src/vibecheck/config.py` is unchanged and is exclusively owned by Wave 1 in `docs/plans/v2-architecture.md` §8. The container still fails at CLI import with the same `ValueError`; Wave 1 must change the default to `field(default_factory=...)`. Cannot be corrected inside 2E ownership. |
| 3. Important — Broken Node scanner links | **Fixed** | `Dockerfile:78-80` recreates npm, npx, and ESLint symlinks; `npm --version`, `npx --version`, and `eslint --version` all pass in the built image. |
| 4. Important — Hidden incompatible core dependencies | **Fixed** | VibeCheck installs with declared dependencies into `/opt/venv`; Semgrep is isolated in `/opt/semgrep-venv`; both virtualenvs pass `pip check` with the required Click/Rich versions. |
| 5. Important — CLI reports version `0.1.0` | **Open — Wave 1 integration seam** | `src/vibecheck/__init__.py` is unchanged and is exclusively owned by Wave 1 in §8. `vibecheck --version` still reports `0.1.0`, while package metadata reports `2.0.0`. Wave 1 must align `__version__`; cannot be corrected inside 2E ownership. |
| 6. Minor — Packaging tests did not execute distribution/image | **Fixed** | `tests/test_packaging.py:283-349` builds and installs the wheel, runs `pip check` and CLI help, and adds an opt-in Docker smoke test for all scanners and both virtualenv checks. |
| 7. Minor — Gitleaks archive lacked checksum verification | **Fixed** | `Dockerfile:6-22` pins architecture-specific SHA-256 values and verifies the download before extraction. |
| 8. Minor — Named `tests/test_report_xss.py` absent | **Closed — accepted plan deviation** | Hostile XSS coverage remains in `tests/test_report_html.py`; §8's exclusive ownership map does not include a separate `test_report_xss.py`, so no code change is required. |

### Wave 1 integration seams

The two remaining failures are explicitly documented here and in the original findings as Wave 1 integration seams:

1. `src/vibecheck/config.py:78`: Python 3.11 rejects the `MappingProxyType({})` dataclass default. Owner: Wave 1.
2. `src/vibecheck/__init__.py:3`: CLI version remains `0.1.0`. Owner: Wave 1.

Both paths are assigned to Wave 1 in `docs/plans/v2-architecture.md` §8, so 2E cannot edit them without violating the disjoint ownership rule. The default suite leaves the expensive Docker build/smoke test skipped; running it with `VIBECHECK_DOCKER_SMOKE=1` appropriately fails at seam 1 until Wave 1 lands its fix.

### Round 2 verdicts

- **Stage 1 — 2E-owned scope:** PASS (conditional on the two documented Wave 1 integration seams)
- **Stage 2 — 2E-owned scope:** PASS
- **Round-2 findings:** 0 new Critical, 0 new Important, 0 new Minor findings; 2 documented Wave 1 seams remain outside 2E ownership.
- **MERGE BLOCKED: no** for the 2E branch. Final integration/Docker release remains blocked until the Wave 1 seams are corrected.
