# Expected-manifest schema

Machine-readable expectations live in `tests/expected/*.json` and mirror the
human register in `samples/PLANTED_FAULTS.md`. They contain only project-relative
paths, documented fake values never appear here, and nothing in a manifest is
executed.

## Top-level keys

- `sample`: sample directory name under `samples/`.
- `description`: short human summary of the fixture and its expectations.
- `faults`: ordered list of planted-fault entries (sorted by ID).
- `known_extras`: triaged real findings that are not planted faults. Every entry
  must include `reason` and `triage_date`; empty when no extra findings are
  observed. `python-buggy.json` and `clean.json` currently list none.
- Clean manifest extras: `planted` (mirrors the empty `faults` list for the
  clean-sample policy in the test plan), `false_alarm_policy` (`"any finding is
  a false positive"`), and `required_status` (`"ran"` for every applicable
  scanner in strict mode).

## Fault entries

- `id`: stable fault ID (`PY-01`..`PY-14`; later phases add `JS-*`, `ND-*`).
- `planted`: plain description of the planted defect.
- `check`: own-check ID (`C1`..`C9`) when applicable, otherwise the source tool
  or family (`ruff`, `bandit`, `pip-audit`).
- `phase_introduced`: earliest phase whose checks can detect the fault (for
  example `PY-01` is 3 via Gitleaks, `PY-12` is 2 via Bandit B501).
- `caught_by_phases`: phases that add a detection source or merge it into the
  canonical finding (for example `PY-02` is `[2, 6]`, `PY-12` is `[2, 3]`).
  Phase-scoped tests select faults where `phase_introduced == N` or `N` is in
  `caught_by_phases`.
- `file`: project-relative POSIX path inside the sample.
- `marker` **or** `locate`:
  - `marker`: exact comment marker text (for example `PLANTED: PY-04`) resolved
    to the unique line in `file` that contains it.
  - `locate`: `{"file_line": 1}` for faults without an in-file marker, currently
    `PY-14` (`.env` existence). The manifest must not pretend such a marker
    exists.
- `line_window`: allowed distance in lines between the marker/locator line and
  the finding line (inclusive). All current entries use `2`.
- `any_of`: non-empty list of acceptable finding identities. Each entry has a
  required `rule` and optional `priority` (`fix_now`/`fix_soon`/`minor`) and
  `confidence` (`high`/`possible`). A fault is caught when at least one finding
  matches an entry's rule, file, line window, and listed priority/confidence.
  Merged faults list every expected source rule ID; once all sources exist,
  `single_merged_finding: true` additionally requires exactly one deduplicated
  finding at that location. `false` imposes no count constraint.
- `requires_network` (optional): `true` when detection needs an online check;
  offline runs report that check as skipped rather than missed. Currently only
  `PY-06` (`pip-audit`).
- `notes` (optional): implementation or phase caveats that do not change
  matching.

## Honesty rules

- The sample files contain only the fake values documented in
  `samples/PLANTED_FAULTS.md`; manifests never contain absolute host paths,
  usernames, or real secrets.
- Phase-scoped tests must only assert facts for checks available in that phase.
  The full 14-fault `python-buggy` manifest is kept in one file so the Phase 6
  full run uses the same IDs and expected rules.
- Live pinned-tool output is the source of truth. If a tool version changes a
  rule, line, or confidence, update the manifest with evidence; never hide a
  finding with `noqa`/`nosec` or by suppressing rules.
- `samples/clean` has no planted faults: any finding on it is a false alarm, and
  strict clean tests require every applicable scanner to have status `ran`.
- `known_extras` entries require a human triage note and date; unexplained
  findings on buggy samples fail strict tests.
