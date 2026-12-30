# VibeCheck v2.2 — Wave 1 Independent Review

**Review scope:** `3d47501..f94acae` on branch `v2.2` (157 files, +21,286/-19,958)
**Review package:** `/tmp/v22-wave1.diff` (43,274 lines; SHA-256 `45cf9ce43b9ab99c9a5421ec7f4742e310b037d3760b58734d6117e86c5ce73c`)
**Date:** 2026-12-27

## Verdicts

- **Stage 1 — Spec compliance: FAIL** (deliverables and gates pass, but two compatibility seams/API contracts regressed)
- **Stage 2 — Quality/security/maintainability: FAIL** (low-budget Mermaid can reference omitted nodes; dead duplicate split remains)
- **Findings:** 0 Critical, 3 Important, 1 Minor
- **WAVE 1 MERGE READY: no**

## Stage 1 — Spec Compliance (Tasks 1–26)

| Requirement | Verdict | Verification |
|---|---|---|
| All 30 runtime god-modules decomposed behind unchanged import paths | **FAIL** | All 30 paths import, and every former `__all__` member remains directly importable, but `vibecheck.ai.reviewer` and `vibecheck.checks.deploy_config` lost their `__all__` declarations (I3). |
| `report/_assets.py` shared HTML shell | **PASS** | `html.py` and `map_html.py` consume the shared CSP, theme CSS/script, sanitizer, safe JSON embed, table wrapper, and clipboard helpers; existing XSS/report tests pass. |
| Mermaid default cap | **PASS** | PrepTracker default output is **51 lines** (`≤ 200`); small graph output is byte-identical to baseline; default output is deterministic. The low-budget API edge case is I2. |
| Architecture lens eligibility narrowing | **PASS** | Only runtime-source eligibility changed; the `400` LoC, `25` exports, and `20`-degree/`200`-LoC thresholds and `_RULE_CAP` are unchanged. |
| Self-map acceptance | **PASS** | Architecture `pass (100)`, `finding_count=0`, `cycle_count=0`, `orphan_node_ids=[]`; 225 nodes / 760 edges. |
| Self-scan | **PASS** | `0 fix_now`, `0 fix_soon` (19 minor; offline scanner skips make the scan incomplete by design). |
| Existing + Wave 1 tests | **PASS** | `1105 passed, 1 skipped` (baseline 1,072 plus 33 new tests). |
| Source size delta | **PASS** | 93 files / 33,041 LoC → 205 files / 33,723 LoC; all runtime modules below the god-module thresholds. |
| Packaging | **PASS** | Wheel build succeeds and contains the new packages and bundled `rules/eslint.config.mjs`. |
| Determinism | **PASS** | Normalized self-map JSON is equal across runs; the only excluded fields are timestamp and runtime durations. Small Mermaid output is byte-identical to baseline. |
| CLI compatibility seams | **FAIL** | `vibecheck.cli._is_inside`, `_is_interactive_tty`, `tempfile`, and `run_scan` retain dynamic interception; `vibecheck.cli._exit_code_for` is captured by submodules and ignores patches (I1). |

## Stage 2 — Findings

### Important

#### I1 — `vibecheck.cli._exit_code_for` monkeypatch seam is no longer effective

**Confidence:** 100

**Locations:** `src/vibecheck/cli_scan.py:15`, `src/vibecheck/cli_scan.py:187`, `src/vibecheck/cli_verify.py:16`, `src/vibecheck/cli_verify.py:137`

**Evidence:** The architecture in `docs/plans/v2.2-architecture.md` §3.4 requires `vibecheck.cli._exit_code_for` to remain a monkeypatch target and requires command bodies to resolve module-level helpers at call time. Both command modules instead import `_exit_code_for` directly from `cli_support` at module load. Replacing `vibecheck.cli._exit_code_for` therefore has no effect.

**Reproduction:** Patch `vibecheck.cli._exit_code_for = lambda report, fail_on: 99`, then invoke `scan` through `CliRunner` on a clean temporary project with `--fail-on none`. The observed exit code is `0`; it should be `99` if the seam is honored. The same stale binding exists in `verify`.

**Fix:** Resolve the helper through `cli_module._exit_code_for(...)` in both command bodies, or inject it as a callable when registering each command. Add a regression test that patches `vibecheck.cli._exit_code_for` and observes the injected exit code for both `scan` and `verify`.

#### I2 — Low-budget clustered Mermaid emits edges to omitted cluster nodes

**Confidence:** 100

**Location:** `src/vibecheck/export/mermaid.py:221-238`

**Evidence:** `emitted_clusters = selected[:node_slots]` emits only part of the selected cluster set, but `_aggregate_cluster_edges(graph, selected)` is computed over the full selected set and the edge loop emits endpoints without checking that both cluster IDs were emitted. A tight `max_lines` budget therefore produces syntactically unusable Mermaid references.

**Reproduction:** Build a three-cluster graph with edges `c1→c2` and `c1→c3`, then call `to_mermaid(graph, detail="clustered", max_lines=10)`. The output contains `c001 -->|"1 imports"| c002` while only `c001` is defined; `c002` and `c003` were omitted.

**Fix:** Filter aggregate edges to endpoints `< len(emitted_clusters)` before emitting them, include dropped-endpoint aggregates in `omitted_edges`, and guarantee that all emitted cluster IDs are defined. Add a regression asserting every emitted edge's endpoints exist in emitted node definitions.

#### I3 — Two decomposed facades lost their public `__all__` declarations

**Confidence:** 99

**Locations:** `src/vibecheck/ai/reviewer.py:261`, `src/vibecheck/checks/deploy_config.py:398`

**Evidence:** At base `3d47501`, `vibecheck.ai.reviewer.__all__` was `["AIReviewer", "OpenAICompatibleReviewer", "SemanticAIReviewer", "create_reviewer", "dry_run_payload"]`, and `vibecheck.checks.deploy_config.__all__` was `["CHECKS", "RULE_METADATA", "DeployConfigCheck", "deploy_config_check"]`. Both declarations disappear at HEAD even though the direct attributes remain. `from ... import *` now exports unrelated imported symbols and `from ... import __all__` fails, violating the Wave 1 no-API-breakage contract.

**Fix:** Restore the exact lists (using the existing exact re-exported objects) at the end of both facades. Extend `tests/test_v22_reexports.py` to compare every old `__all__` entry against the decomposed module, not only selected direct imports.

### Minor

#### M1 — Split left dead duplicate definitions in private modules

**Confidence:** 96

**Locations:** `src/vibecheck/_doctor_probes.py:208`, `src/vibecheck/_diff_git.py:15-25`

**Evidence:** `_doctor_probes._probe_version` is an unused copy of the live seam implementation in `doctor.py`. `_diff_git.py` also retains unused duplicate `MAX_*` constants, `_HUNK_HEADER`, and `_GIT_ESCAPE_BYTES`; the live values and parsing definitions now reside in `diff.py` and `_diff_parse.py`. These are not runtime failures, but they are exactly the drift-prone duplication Wave 1 was intended to remove.

**Fix:** Remove the unused copies, or make one implementation authoritative and delegate the public seam wrapper to it. Keep all byte caps in `diff.py` as the documented monkeypatch seam.

## Live Command Summary

- `git status --short`: clean
- `git branch --show-current`: `v2.2`
- `git rev-parse --short HEAD`: `f94acae`
- `python3 -m pytest tests -q`: **1105 passed, 1 skipped in 141.78s**
- `ruff check src tests`: **All checks passed!**
- `PYTHONPATH=src python3 -m vibecheck map . --offline --lens all --json /tmp/vc-self.json`:
  - 225 nodes / 760 edges
  - architecture `pass (100)`, 0 findings
  - boundaries `pass (100)`, ops `warn (87)`, reliability `pass (100)`
  - `cycle_count=0`, `orphan_node_ids=[]`
- `PYTHONPATH=src python3 -m vibecheck scan . --offline --fail-on none --json -`:
  - 19 findings: `0 fix-now`, `0 fix-soon`, `19 minor`
- PrepTracker Mermaid:
  - `/tmp/preptracker-LMlQ`: 478 nodes / 256 edges
  - Mermaid output: **51 lines**
- Public surface audit:
  - all 30 runtime module paths import successfully
  - all former `__all__` members remain directly importable
  - two `__all__` declarations missing (I3)
  - all `pyproject` build packages present in the wheel
- Behavioral parity:
  - `samples/messy_app` graph JSON and scan JSON match baseline after excluding timestamps and durations
  - small Mermaid output SHA-256 matches baseline
  - repeated self-map JSON matches after excluding `generated_at`

## Final Decision

**WAVE 1 MERGE READY: no**

## Round 2 re-review

**Review scope:** `f94acae..ffb4902` on branch `v2.2` (9 files, +165/-52)
**Date:** 2026-12-27

### Verdicts

- **I1–I3, M1:** **FIXED**
- **Still open:** 0
- **New findings:** 0
- **Stage 1 — Spec compliance: PASS**
- **Stage 2 — Quality/security/maintainability: PASS**
- **WAVE 1 MERGE READY: yes**

### Per-finding status

| Finding | Status | Verification |
|---|---|---|
| I1 — CLI `_exit_code_for` seam | **FIXED** | Both command bodies now resolve `cli_module._exit_code_for(...)` at call time. A regression test patches `vibecheck.cli._exit_code_for` and observes exit code 99 for both `scan` and `verify`. |
| I2 — Low-budget Mermaid undefined endpoints | **FIXED** | Cluster edges are filtered to emitted cluster IDs before rendering. The previous three-cluster/`max_lines=10` reproduction now emits only `c001` and omits both unrenderable edges. The new endpoint-validity test passes. |
| I3 — Lost facade `__all__` declarations | **FIXED** | Exact baseline `__all__` lists are restored in `ai/reviewer.py` and `checks/deploy_config.py`; the expanded re-export test verifies both lists and attributes. |
| M1 — Dead duplicate split definitions | **FIXED** | `_probe_version` was removed from `_doctor_probes.py`, and duplicate limit constants/regexes were removed from `_diff_git.py`. The cleanup regression test passes. |

### Live Command Summary

- `python3 -m pytest tests/test_v22_review_fixes.py tests/test_v22_reexports.py -q`: **22 passed**
- `python3 -m pytest tests -q`: **1109 passed, 1 skipped in 137.08s**
- `ruff check src tests`: **All checks passed!**
- `git diff --check`: clean
- Self-map: architecture `pass (100)`, 225 nodes / 760 edges, 0 cycles / 0 orphans
- Self-scan: `0 fix-now`, `0 fix-soon`

### Round 2 Final Decision

**WAVE 1 MERGE READY: yes**
