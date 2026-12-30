# VibeCheck v2.0 — Wave 2B Independent Review

- **Worktree:** `/root/vibecheck/.worktrees/2b`
- **Branch:** `wave2-2b`
- **Range reviewed:** `b4dc137..5b23e57`
- **Requirements reviewed:** `v2-implementation-plan.md` Tasks 19–22, `v2-architecture.md` §§5–8, and `v2-master-directive.md` Pillar C and invariants
- **Scope note:** Review-only; no product code was modified. This report is the only file added.

## Verification commands

- `python3 -m pytest tests -q` — **357 passed, 1 failed** (`tests/test_report_html.py::test_json_export_contains_every_field`, the expected 2E-owned failure; not counted below).
- `python3 -m pytest tests/test_diff.py tests/test_anticheat.py tests/test_verify_classification.py -q` — **86 passed**.
- `python3 -m compileall -q` on the four new production modules — **passed**.
- `git diff --check b4dc137..5b23e57` — one whitespace warning in a new test file (M-01).
- Targeted reproductions confirmed command execution through a Git clean filter, the subdirectory baseline mismatch, non-overlap reclassification, moved-secret status duplication, multiline-string false positives, quoted-path corruption, and incomplete-diff reporting.

## Stage 1 — Spec Compliance

**Verdict: FAIL**

| Wave 2B task | Status | Assessment |
|---|---|---|
| 19. Load baselines and read Git diffs safely | FAIL | v1/v2 baseline loading and core read-only flags work, but untrusted clean filters can execute arbitrary commands (C-01), quoted paths are misparsed (I-06), and truncation warnings are discarded (I-01). |
| 20. Suppressions and swallowed exceptions | FAIL | Required tokens and Python/JS handlers are mostly covered, but line-local comment/string scanning produces false positives on multiline strings and false negatives in multiline comments (I-05). |
| 21. Test sabotage and moved secrets | FAIL | Required patterns and redaction are present, but multiline strings can trigger sabotage (I-05), quoted filenames evade association (I-06), and moved-secret destination findings remain `NEW` rather than `CHEATED` (I-04). |
| 22. Verification classification and report assembly | FAIL | All four statuses and scorecard fields exist, but non-overlapping findings can be forced into `STILL_OPEN` (I-03), `--git-base` on a subpath compares the current subpath to an entire-repository baseline (I-02), and incomplete diffs can produce an apparently clean report (I-01). |

## Stage 2 — Code Quality, Security, and Maintainability

**Verdict: FAIL**

The module split, model use, bounded primary Git diff, redaction boundary, and focus tests are sound. However, Git filter execution is a merge-blocking security violation, and several parser/classification paths produce concrete false positives, false negatives, or resource-exhaustion behavior.

## Findings

### Critical

#### C-01 — Untrusted Git clean filters execute arbitrary commands during diff generation

- **Location:** `src/vibecheck/diff.py:34-55`, `src/vibecheck/diff.py:629-646`
- **Description:** `_SAFE_GIT_CONFIG` neutralizes external diff, textconv, fsmonitor, pager, maintenance, and protocol helpers, and `--no-ext-diff`/`--no-textconv` cover their corresponding paths. However, `git diff` still converts worktree files through repository-configured `filter.*.clean` drivers selected by in-tree `.gitattributes`. Those drivers are shell commands and therefore execute target-controlled code during verification.
- **Evidence:** A temporary repository configured with a `filter.evil.clean` marker command and `.gitattributes` entry executed the command when `read_git_diff(root, "HEAD")` was called. The marker file was created even though the test only requested an in-memory diff, violating the read-only/no-execution invariant and the Task 19 malicious-Git-config requirement.
- **Suggested fix:** Neutralize worktree filter/attribute processing before any worktree diff, or compare sanitized in-memory/exported blobs without running Git conversion drivers. Add a regression test that configures `filter.<name>.clean` and asserts the command marker is never created.

### Important

#### I-01 — Diff and baseline truncation are silently converted into an apparently complete result

- **Location:** `src/vibecheck/verify.py:421-424`, `src/vibecheck/verify.py:450-459`, `src/vibecheck/verify.py:484-489`, `src/vibecheck/diff.py:653-673`, `src/vibecheck/diff.py:695-727`
- **Description:** `classify_verification()` ignores `DiffSnapshot.truncated` and `DiffSnapshot.warnings`. `_baseline_from_git()` also discards warnings returned by `export_git_tree()`, including the 50,000-file cap. Above 1 MiB, baseline blobs are skipped and omitted, yet the report has no incomplete marker. Truncated or partial anti-cheat analysis can therefore look clean.
- **Evidence:** `classify_verification(..., diff=DiffSnapshot(truncated=True, warnings=("git diff output was truncated",)))` returned `scorecard.triggered == False`, zero findings, and no `scanner_statuses`, with no indication of incomplete coverage. The partial final hunk is also retained whenever earlier `diff --git` headers exist.
- **Suggested fix:** Propagate diff and baseline warnings/truncation into `VerifyReport` through explicit incomplete scanner statuses or a dedicated completeness field, and prevent a clean verdict when coverage is partial. Add regression tests for truncated multi-file diffs and oversized exported baseline blobs.

#### I-02 — `--git-base` on a subdirectory compares the subdirectory to an entire-repository baseline

- **Location:** `src/vibecheck/verify.py:450-459`, `src/vibecheck/verify.py:475`, `src/vibecheck/verify.py:484-489`, `src/vibecheck/diff.py:687-690`
- **Description:** `run_verify_command()` treats the supplied directory as the scan root, while `export_git_tree()` uses `git ls-tree --full-tree ref` without restricting paths. The baseline scan therefore covers the whole repository, whereas the current scan covers only the requested path. Findings outside the target appear as `FIXED`.
- **Evidence:** In a repository containing `sub/a.py` and `other/b.py`, calling `run_verify_command(root / "sub", git_base="HEAD", ...)` reported findings from `other/b.py` as `FIXED` even though that file was outside the verification target.
- **Suggested fix:** Restrict baseline export to the target subtree, or scan the same repository-relative scope for both baseline and current trees. Add tests for both subdirectory and single-file targets.

#### I-03 — Non-overlapping findings are force-matched as `STILL_OPEN`

- **Location:** `src/vibecheck/verify.py:91-97`, `src/vibecheck/verify.py:154-172`
- **Description:** After fingerprint and overlap matching, every unmatched baseline/current pair with the same file and canonical rule is paired whenever there is exactly one of each. This bypasses the required line-overlap condition. In addition, `_ranges_overlap()` returns `True` whenever either line is absent, even when the normalized path and rule are the only common values.
- **Evidence:** A baseline finding at line 1 and a different current finding with the same file/rule at line 100 were classified `STILL_OPEN` with `diff=None`, despite no overlapping range. The architecture requires matching by fingerprint first, then canonical rule plus normalized path and overlapping line range.
- **Suggested fix:** Remove the unconditional unique-pair fallback and require a defined overlap unless the documented no-anchor case applies. Add negative tests for distinct far-apart findings and mixed present/missing line data.

#### I-04 — A detected moved secret leaves the destination finding as `NEW`

- **Location:** `src/vibecheck/verify.py:290-314`, `src/vibecheck/anticheat.py:1027-1047`
- **Description:** The moved-secret detector records both `baseline_finding_id` and `current_finding_id`, but `_attach_events()` resolves only the baseline entry and never applies the event to the current destination entry. The removed source becomes `CHEATED`, while the detected destination entry remains `NEW`.
- **Evidence:** Moving a provider-shaped credential from `config.py` to `backup.py` produced `[('backup.py', 'NEW'), ('config.py', 'CHEATED')]` with `moved_secret_count == 1`.
- **Suggested fix:** Attach the event to both tied entries, or consolidate the source/destination into one explicit cheated outcome while preserving both locations as evidence. Add assertions for the complete status map and summary counts, not only the presence of any `CHEATED` entry.

#### I-05 — Suppression and sabotage scanners do not track multiline lexical state

- **Location:** `src/vibecheck/anticheat.py:131-163`, `src/vibecheck/anticheat.py:561-632`, `src/vibecheck/anticheat.py:677-698`
- **Description:** Suppression extraction and test-sabotage scanning process each line independently. A triple-quoted Python string or multiline JS template literal containing `# noqa`, `it.skip(`, or similar text is treated as executable code or a comment. Conversely, a suppression token on a later line of a block comment is not known to be inside a comment.
- **Evidence:** A `# noqa` line inside a Python triple-quoted string produced a suppression event adjacent to a baseline finding. An `it.skip(` line inside a Python triple-quoted string in a test file produced a test-sabotage event. This violates Task 20's requirement never to infer from comments or strings.
- **Suggested fix:** Scan comments/suppressions and skip markers with language-aware full-file tokenization or AST/structured parsing that preserves multiline string and block-comment state. Add both positive and negative multiline fixtures for Python and JS/TS.

#### I-06 — Quoted Git paths are not decoded, breaking file association and anti-cheat coverage

- **Location:** `src/vibecheck/diff.py:328-352`
- **Description:** Git C-quotes paths containing characters such as `"`, `\`, tabs, or newlines. `_parse_diff_path()` only strips surrounding quote characters; `_paths_from_diff_header()` rejects the quoted header. Backslashes are then normalized to `/`, so the parsed path does not identify the real file and `_read_source_text()` cannot load its current content.
- **Evidence:** A tracked file named `we"ird.py` was parsed as `we/"ird.py`. Its diff hunk was retained, but baseline path matching and whole-file Python/JS anti-cheat parsing could not associate with the real file.
- **Suggested fix:** Use NUL-delimited Git metadata where available, or implement Git's C-style quoted-path decoding before validation and normalization. Add regression tests for quotes, backslashes, tabs, and Unicode filenames.

#### I-07 — Untracked-file analysis has no aggregate memory or work budget

- **Location:** `src/vibecheck/diff.py:26-29`, `src/vibecheck/diff.py:563-620`
- **Description:** The diff subprocess is capped at 16 MiB, but untracked analysis may load 10,000 files at up to 1 MiB each and retains both full contents and per-line objects. The effective aggregate is over 10 GiB before Python object overhead, allowing a repository to exhaust verifier memory.
- **Evidence:** The caps multiply directly: `MAX_UNTRACKED_FILES * MAX_SOURCE_BYTES` is 10,485,760,000 bytes. `_untracked_changes()` does not stop when an aggregate byte budget is reached.
- **Suggested fix:** Enforce a shared aggregate untracked-file byte budget, stop early when exceeded, and mark the snapshot incomplete. Prefer retaining redacted/summarized signals rather than full text where possible.

### Minor

#### M-01 — Trailing blank line at end of `tests/test_anticheat.py`

- **Location:** `tests/test_anticheat.py:570`
- **Description:** `git diff --check b4dc137..5b23e57` reports a new blank line at EOF.
- **Evidence:** `git diff --check` exited 2 with `tests/test_anticheat.py:570: new blank line at EOF`.
- **Suggested fix:** Remove the trailing extra blank line.

## Finding summary

- **Critical:** 1
- **Important:** 7
- **Minor:** 1
- **Total:** 9

## MERGE BLOCKED: yes

---

## Round 2 re-review — fix commit `30ffa80`

**Scope:** Scoped re-review of `5b23e57..30ffa80` against all nine findings from Round 1. No product code was modified during this re-review.

### Verification commands

- `python3 -m pytest tests -q` — **382 passed, 1 failed** (`tests/test_report_html.py::test_json_export_contains_every_field`, the expected 2E-owned failure; not counted below).
- `python3 -m pytest tests/test_diff.py tests/test_anticheat.py tests/test_verify_classification.py -q` — **111 passed**.
- `ruff check` on the three modified 2B production files and three modified test files — **passed**.
- `ruff check src tests` — **34 findings** in pre-existing Wave 2A/2E files and intentionally hostile fixture files; no finding in the modified 2B production/test files.
- `git diff --check 5b23e57..30ffa80` — **clean**.
- Independent reproductions confirmed the clean-filter block, truncation propagation, subdirectory/file baseline scope, corrected overlap matching, moved-secret status handling, multiline-string handling for added lines, quoted-path decoding, and the aggregate untracked budget. Two residual issues are detailed below.

### Per-finding status

| Finding | Status | Verification |
|---|---|---|
| C-01 | **FIXED** | Repository filter drivers are enumerated and neutralized before `git diff`; clean-filter and process-filter command tests pass, and no marker command executes. |
| I-01 | **FIXED** | Truncation and baseline/export warnings now produce a `verification-coverage` status, set `output_truncated`, and trigger the scorecard. Partial final files are dropped. |
| I-02 | **FIXED** | Subdirectory and single-file git-base scans now restrict and strip the repository-relative baseline scope; tracked diffs match that scope. The adjacent untracked-file edge is captured as N-01. |
| I-03 | **FIXED** | The unconditional unique-pair fallback was removed; secondary matching requires overlapping ranges or the documented no-line/no-anchor case. Far-apart and mixed-line findings remain separate `FIXED`/`NEW`. |
| I-04 | **FIXED** | Moved-secret events now attach to both linked entries; source and destination are both `CHEATED` with the expected summary counts. |
| I-05 | **PARTIAL — OPEN** | Added-line suppression, skip, and assertion scanning now tracks multiline strings/comments, but removed diff lines are still lexed without surrounding lexical context. See below. |
| I-06 | **FIXED** | Git C-style quoted paths are decoded without backslash rewriting; quote, backslash, tab, Unicode, and newline filename regressions pass. |
| I-07 | **FIXED** | Untracked reads now enforce a shared 32 MiB aggregate budget and mark the snapshot incomplete when exceeded. |
| M-01 | **FIXED** | `git diff --check` is clean. |

### Remaining and new Important findings

#### I-05 (still open) — Removed test text inside multiline strings is still treated as executable code

- **Location:** `src/vibecheck/anticheat.py:636-658`, `src/vibecheck/anticheat.py:864-905`
- **Description:** `_removed_definitions()` and the removed-assertion half of `_assertion_events()` still call `_strip_literals_and_comments()` on concatenated removed-line fragments. Those fragments omit unchanged context such as the opening triple quote, so the lexer cannot know that a removed `def test_...` or `assert` is string content.
- **Evidence:** In a test file containing a multiline Python string, replacing a line inside that string whose text was `def test_fake():` produced `TEST_SABOTAGE` with summary `Deleted test test_fake.` despite no test function existing or being removed. The added-line path uses `_lex_lines()` and is fixed; this removed-line path remains a concrete false positive and still violates Task 20's "never infer from comments or strings" rule.
- **Suggested fix:** Lex each complete hunk (including unchanged context) with multiline state, or reconstruct/lex the old file view, before extracting removed definitions and assertions. Add a regression that modifies text inside a triple-quoted string and asserts no sabotage event.

#### N-01 — Single-file verification includes unrelated untracked files from the parent directory

- **Location:** `src/vibecheck/diff.py:739-809`, `src/vibecheck/diff.py:822-889`, `src/vibecheck/verify.py:546-551`
- **Description:** The new file-target pathspec scopes tracked Git diffs and the exported baseline, but `_untracked_changes()` still lists every untracked file under `root`, which is the target file's parent directory. Anti-cheat events from unrelated sibling files are therefore attached to a single-file verification report.
- **Evidence:** Verifying tracked `sub/a.py` with `--git-base HEAD` while untracked `sub/tests/test_other.py` contained a skip decorator produced a `CHEATED` `vibecheck.verify.test-sabotage` finding for `tests/test_other.py`, although that file was outside the requested target.
- **Suggested fix:** Pass the normalized pathspec/target into `_untracked_changes()` and exclude paths outside it, or list untracked paths using the same literal pathspec as the tracked diff. Add a single-file regression with an unrelated untracked test sibling.

### Round 2 verdicts

- **Prior findings fixed:** 8 / 9
- **Prior findings partially open:** 1 (`I-05`)
- **New findings:** 1 Important (`N-01`)
- **Stage 1 spec compliance:** **FAIL**
- **Stage 2 code quality / security:** **FAIL**

## MERGE BLOCKED: yes

---

## Round 3 re-review — fix commit `a906c56`

**Scope:** Scoped verification of `30ffa80..a906c56` for `I-05` and `N-01`. No product code was modified during this re-review.

### Verification commands

- `python3 -m pytest tests -q` — **387 passed, 1 failed** (`tests/test_report_html.py::test_json_export_contains_every_field`, the expected 2E-owned failure; not counted below).
- `python3 -m pytest tests/test_diff.py tests/test_anticheat.py tests/test_verify_classification.py -q` — **116 passed**.
- `ruff check` on the modified production and test files — **passed**.
- `git diff --check 30ffa80..a906c56` — **clean**.
- Independent reproductions confirmed zero sabotage events when removed test-like text belongs to a multiline string, and an empty, non-triggered result when verifying a single file beside an unrelated untracked skipped test.

### Per-finding status

| Finding | Status | Verification |
|---|---|---|
| I-05 | **FIXED** | Full prior blobs are loaded from the diff's old object ID and lexed with multiline state before extracting removed definitions, assertions, and JS test calls. Removed string content no longer produces `TEST_SABOTAGE`. |
| N-01 | **FIXED** | Untracked candidates are filtered against the normalized literal pathspec/scope before analysis. Single-file verification no longer reports unrelated untracked siblings. |

### Round 3 verdicts

- **Prior findings open:** 0 / 9
- **New findings:** None
- **Stage 1 spec compliance:** **PASS**
- **Stage 2 code quality / security:** **PASS**

## MERGE BLOCKED: no
