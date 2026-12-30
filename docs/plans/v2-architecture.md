# VibeCheck v2.0 Architecture

Status: frozen design for implementation on branch `v2`.  
Source of truth: `docs/plans/v2-master-directive.md`. This document decides the
interfaces and internal boundaries that the directive leaves open.

## 1. Intent

VibeCheck v2.0 is a local, read-only security and quality scanner for AI-assisted
projects. It combines deterministic built-in checks, optional external scanners,
anti-cheat verification, machine-readable exports, an MCP server, and an optional
semantic review layer. Its first duty is to tell the truth: an incomplete scan is
reported as incomplete, and no output path may disclose a raw secret.

### Goals

- Produce one canonical, typed report independent of which scanner found an issue.
- Make the useful core path work with only Python 3.11+, Click, and Rich.
- Make `--offline` a testable, zero-network guarantee.
- Preserve useful v1 behavior while replacing lossy merge, masking, and reporting code.
- Give agents exact, redacted, actionable remediation bundles.
- Make verification resistant to suppress-and-ignore cheating without modifying Git.
- Keep every feature independently testable and every parallel workstream file-disjoint.

### Non-goals

- Hosted scanning, telemetry, accounts, or a cloud control plane.
- Automatic code modification, dependency installation, or execution of target code.
- A plugin marketplace or arbitrary third-party scanner API.
- A general SAST replacement or network vulnerability database owned by VibeCheck.
- Prompt engineering that sends target content to an LLM without opt-in and redaction.

### Anti-goals

- A clean-looking report when a requested scanner did not run.
- Raw scanner stdout/stderr in any persisted or rendered object.
- Secret detection based on a single scanner or a single output adapter.
- Line-number-only identity for a finding.
- Ad hoc HTML assembly from string fragments.
- Behavior that changes because a target repository contains linter configuration.
- Using AI output as authority to suppress, downgrade, or execute anything.

### Non-negotiable invariants

1. Strictly read-only on target repos: never import, execute or evaluate target repository code, never install dependencies into the scanned project, never write reports or cache/state files inside the scanned folder unless the user explicitly passes an output path inside it.
2. Zero secret leakage everywhere: raw secret values must never appear unmasked in HTML reports, JSON outputs, SARIF files, terminal logs, prompt bundles, MCP tool responses, or outbound `--ai` payloads. Mask consistently (e.g. `AKIA************B3VC`) across both native checks and external scanner messages (including Bandit/Semgrep/Gitleaks quotes).
3. Radical honesty over false reassurance: if a scanner is missing, timed out, skipped, or inapplicable, explicitly report its status and reason. Never present an incomplete scan as "clean".
4. Plain English first: every finding explains where it is, what is broken, what bad thing can happen in real life, and how to fix it without assuming CWE/AppSec jargon.
5. Offline deterministic core by default: base `vibecheck scan <path>` stays fast, deterministic, functional without an LLM key or network (`--offline` guarantees zero outbound requests).

### Constraints

- Python 3.11 or newer; Click 8.1.8 and Rich 13.9.4 are the only runtime dependencies required for the core.
- The MCP server and AI layer use the standard library; no runtime MCP or HTTP SDK is required. Optional extras may be empty and exist only to communicate installation intent.
- Tests use pytest; `ruff` is a development tool only.
- Target code is data, never an importable or executable dependency.
- All outputs are deterministic given the same file snapshot, configuration, scanner versions, and clock value. Ordering is explicitly defined rather than inherited from concurrency.
- Files are capped and streamed safely; no operation may trust target-controlled sizes, paths, encoding, or scanner output.

## 2. Chosen Architecture and Alternatives

### Chosen approach

A **snapshot → parallel adapters → canonical merge → typed report → renderers/exporters**
pipeline. A single `ScanEngine` owns target validation, the bounded file snapshot,
configuration, scheduling, cancellation, cache access, and final redaction. Checks and
external runners are adapters that return typed results; they cannot write files or render
anything. Reports are immutable models. HTML, terminal, JSON, SARIF, prompt bundles, MCP,
and AI prompts are offshoots of those models, so redaction and completeness metadata cannot
diverge by renderer.

The design deliberately separates:

1. **Discovery and trust boundary** (`filesystem.py`, `ignore.py`): decides which bytes are safe
   to read and never follows a target symlink.
2. **Analysis adapters** (`checks/`, `runners/`): inspect the snapshot and emit findings.
3. **Canonicalization** (`rules.py`, `merge.py`): assigns rule taxonomy, fingerprint, priority,
   and stable order.
4. **Policy** (`config.py`, readiness calculation): decides thresholds, disabled rules, and
   deployment state.
5. **Presentation and protocol** (`report/`, `export/`, `mcp_server.py`, `ai/`): consumes only
   already-redacted models and never rescans source files.

### Rejected alternatives

- **Keep scanner-specific dictionaries and render directly:** rejected because v1's JSON,
  HTML, merge, and status contracts already drifted. Typed models are the only shared seam.
- **Run only external binaries and fall back to regex:** rejected because base safety coverage
  must work without external tools and regex cannot reliably parse Python, JSON, TOML, SQL,
  Dockerfiles, or JS/TS tokens.
- **One process per built-in check:** rejected because serialization, startup cost, and
  cross-platform pickling outweigh timeouts for bounded pure-Python checks. Subprocesses are
  killed strictly; built-in work is input-bounded and deadline-cooperative.
- **A write-through cache keyed by modification time:** rejected because mtimes are
  target-controlled. Content digests plus engine/rule versions are required.
- **A template dependency for HTML:** rejected to keep the core dependency-free; typed
  escaped rendering plus a small static template meets the self-contained requirement.
- **One global merge by line number:** rejected because it drops distinct issues and breaks
  under line shifts. Canonical fingerprint grouping is used instead.
- **Automatic remediation through an agent or subprocess:** rejected by the read-only invariant.

## 3. Module Layout and Responsibilities

| Module | Responsibility |
|---|---|
| `models.py` | Frozen domain types, enums, serialization, fingerprint derivation, v1 coercion. |
| `config.py` | TOML/env/CLI precedence, validation, immutable scan settings. |
| `ignore.py` | Gitignore-style matching for `.vibecheckignore`, includes, excludes, and mandatory excludes. |
| `filesystem.py` | Root anchoring, no-follow traversal, bounded reads, file index, content digests. |
| `redaction.py` | The only secret masking implementation and recursive payload redactor. |
| `rules.py` | Canonical rule metadata, aliases, source priority, rule listing/explanation. |
| `merge.py` | Canonicalization, fingerprint/line-overlap grouping, deterministic winner selection. |
| `cache.py` | Optional OS-user cache; stores hashed keys and redacted findings only. |
| `engine.py` | Dependency-free scan orchestration, deadlines, concurrency, statuses, readiness. |
| `checks/base.py` | Built-in check protocol, `CheckContext`, shared finding/parser helpers. |
| `checks/__init__.py` | Auto-discovers modules in the trusted checks package and validates their metadata. |
| `checks/*.py` | The nine hardened checks and six v2 check families. |
| `runners/base.py` | Runner protocol and safe bounded subprocess execution. |
| `runners/*.py` | External scanner command construction and strict output adapters. |
| `verify.py` | Baseline loading and finding classification. |
| `diff.py` | Read-only unified-diff model from `--git-base`. |
| `anticheat.py` | Suppression, swallowed-exception, test-sabotage, and moved-secret detectors. |
| `mcp_server.py` | Newline-delimited JSON-RPC 2.0 stdio server and tool dispatch. |
| `export/sarif.py` | SARIF 2.1.0 serializer. |
| `export/prompt_bundle.py` | Dependency-ordered remediation Markdown. |
| `export/markdown.py` | CI comment Markdown. |
| `ai/` | Opt-in file selection, redacted prompts, stdlib HTTP client, response validation. |
| `report/html.py` | Auto-escaped single-file interactive HTML renderer. |
| `report/text.py` | Rich renderer with markup injection disabled. |
| `report/json.py` | Canonical JSON serializer for scan and verify reports. |
| `doctor.py` | Scanner inventory, versions, fallback coverage, OS install commands. |
| `cli.py` | Click command surface, exit-code translation, atomic output writes. |

No feature module imports `cli.py`. No renderer imports a scanner or reads a target file. No
check or runner writes to disk.

## 4. Data Flow

### Scan

1. Resolve the user-supplied target once. A file target becomes a one-file project whose
   project root is its parent; a directory target becomes the project root.
2. Load `vibecheck.toml`, then apply environment and CLI overrides. A project config is read
   only from the target root. Explicit config paths are permitted.
3. Build `IgnoreMatcher` from mandatory excludes, `.vibecheckignore`, config include/exclude,
   and CLI include/exclude.
4. Snapshot the tree in sorted relative-path order. Do not follow symlinks. Capture size,
   `lstat` mode, content digest, and bounded decoded text. Limit count, total bytes, and file
   size. Record truncation/skip reasons as warning strings, never raw content.
5. Detect profile fields from snapshot names and parsed manifest metadata.
6. Schedule applicable built-in checks and external runners. Each task receives the same
   immutable `CheckContext`/`RunnerContext`; there is no shared mutable state.
7. Validate adapter output. Normalize paths, reject outside-root paths, assign canonical rule
   IDs, redact every string field, compute fingerprints, and retain the adapter's raw
   `rule` for provenance.
8. Merge duplicates and sort findings deterministically.
9. Compute `ScanSummary` and `DeployReadiness`. Any missing, failed, timed-out, or
   truncated requested coverage sets `summary.incomplete = true`.
10. Return `ScanReport`. Only after this point may `cli.py` serialize or write an explicit
    output path.

### Verify

1. Run a normal scan of the current tree.
2. Obtain an old tree view from either the baseline JSON's recorded fingerprints/verified
   location data or a read-only `git diff` against `--git-base`.
3. Build additions/deletions from the diff and current findings from the scan.
4. Run anti-cheat detectors on changed lines and their surrounding context.
5. Match current and baseline findings by fingerprint first, then canonical rule plus
   normalized path and overlapping line range.
6. Emit a status for every baseline/current finding: `FIXED`, `STILL_OPEN`, `NEW`, or
   `CHEATED`. Emit synthetic findings for anti-cheat evidence not tied to a baseline item.
7. Produce `VerifyReport`; JSON, HTML, terminal, and MCP are projections of it.

### Doctor

Doctor performs binary probing and optional version calls with a 2-second timeout. It does
not scan project files. Each external scanner is mapped to built-in fallback rule IDs so a
missing binary is not presented as absent coverage.

## 5. Operational Semantics

### Configuration and precedence

Precedence, highest first: **explicit CLI option → environment → root `vibecheck.toml` →
built-in default**. Arrays from a higher layer replace lower layers rather than concatenate,
except mandatory excludes, which cannot be removed. `VIBECHECK_*` variables mirror the
fields below: `VIBECHECK_OFFLINE`, `VIBECHECK_FAIL_ON`, `VIBECHECK_CACHE`,
`VIBECHECK_CACHE_DIR`, `VIBECHECK_CONCURRENCY`, and `VIBECHECK_CONFIG`. Boolean parsing is
case-insensitive `true|false|1|0`; any other value is a configuration error.

`vibecheck.toml` uses schema version `1`:

```toml
schema_version = 1

[scan]
offline = false
fail_on = "fix_now"                  # fix_now | fix_soon | minor | none
concurrency = 4
runner_timeout_seconds = 120.0
scan_timeout_seconds = 600.0
max_files = 50_000
max_file_bytes = 1_048_576
max_total_file_bytes = 104_857_600
max_scanner_output_bytes = 10_485_760
include = []                         # project-relative gitignore-style patterns
exclude = []
cache = true
cache_dir = ""                       # empty means the OS user cache directory

[ai]
max_files = 20
timeout_seconds = 60.0

[packages]
trusted = []                         # exact names or glob patterns, e.g. "acme-*"

[rules]
disabled = []                        # canonical rule IDs

[rules."vibecheck.auth.insecure-cookie"]
enabled = true
severity = "fix_soon"                # optional override
confidence = "high"                  # optional override
```

An unknown key, wrong type, invalid enum, negative limit, timeout `<= 0`, concurrency outside
`1..64`, or unknown canonical rule in `[rules]` is a startup error with exit code 2. The
configuration never stores provider credentials.

### Ignore semantics

- Mandatory exclusions are basename-scoped below the target root: `.git`, `node_modules`,
  `.venv`, `venv`, `dist`, `build`, `.next`, `__pycache__`, `.mypy_cache`,
  `.pytest_cache`, and `site-packages`. Ancestor path names never suppress the entire target.
- `.vibecheckignore` is read only from the target root when the target is a directory. It uses
  gitignore syntax: blank/comment lines, `!` negation, leading `/` anchoring, trailing `/` for
  directories, `**`, `*`, `?`, and character classes. Rules are evaluated in file order,
  last match wins. A negation cannot re-include a mandatory exclude or a symlink.
- `[scan].exclude`, `--exclude`, and `.vibecheckignore` all feed one matcher. Precedence is
  last-match-wins over the ordered list: `.vibecheckignore`, config exclude, CLI exclude.
- If `include` is non-empty, a non-directory path must match at least one include pattern.
  Explicit include patterns cannot override mandatory excludes or size guards.
- Ignore patterns are normalized to POSIX separators and matched against the root-relative
  path only. Invalid patterns are configuration errors; malformed UTF-8 in the ignore file is
  decoded with replacement and produces a warning.

### Filesystem and resource guards

- The root and every candidate are anchored to an already resolved root. Entries that are
  symbolic links are skipped; target symlinks are never followed, which also prevents loops
  and TOCTOU escapes. No parent-directory traversal can escape the root.
- Every read uses a no-follow handle where the platform supports it, checks `fstat` after
  opening, and reads at most `min(file size, max_file_bytes) + 1`. A changed type or size is a
  skipped file, not an unbounded read.
- Files over 1 MiB, total content over 100 MiB, or more than 50,000 files are not read.
  Traversal stops adding content when the guard is reached, marks the report incomplete, and
  records a customer-safe reason. Other tasks still report their own statuses.
- A NUL byte in the first 8 KiB classifies a file as binary and skips it, regardless of
  suffix. Text is decoded as UTF-8 with replacement; replacement is counted in warnings.
- Archives are treated as opaque files, never extracted. Compressed content with a source
  suffix still obeys the byte cap.
- Scanner stdout and stderr are read incrementally and capped at 10 MiB per stream. Crossing
  the cap terminates the child, sets `output_truncated`, and marks the runner failed.
- Every subprocess uses an argv list, `shell=False`, a sanitized environment, isolated
  configuration flags, and its own process group where supported. No target install command
  or lifecycle hook is ever invoked.

### Concurrency and cancellation

`ScanEngine` uses a bounded `ThreadPoolExecutor` for built-in checks and runners. Every task
returns a typed result; shared values are immutable. Deterministic sorting happens after all
tasks finish, so completion order never affects output.

External runners use a child process with the lesser of the runner timeout and remaining
scan deadline. Timeout or user interruption terminates the process group, waits briefly,
then kills it. Built-in checks call the file index, which checks the deadline/cancel event
between files and raises a private `ScanInterrupted`; no check can continue over an already
exhausted budget. Parsing uses only bounded content and fixed, reviewed expressions. A
failed/timed-out task becomes a `ScannerStatus`, not an exception that hides other results.
At `scan_timeout_seconds`, pending tasks are cancelled, running children terminated, and the
result is marked incomplete.

### Content-hash cache

The cache is per task and stores only: a versioned key, a redacted serialized result,
findings count, and creation time. A key is
`SHA-256("cache-v1\0"+task_name+"\0"+task_version+"\0"+config_digest+"\0"+sorted_file_sha256_digests)`.
No target path, source text, secret, or absolute root is stored. External scanner results
are cached only when their declared input file set is complete and their version is known.
A `CACHED` status is counted with `scanners_ran` for coverage because it represents a
successfully executed prior result for the identical content/version key; it is not counted
as a new run and its reason identifies the cache.

Default location follows the OS user cache convention (`XDG_CACHE_HOME/vibecheck`,
`~/Library/Caches/vibecheck`, or `%LOCALAPPDATA%\vibecheck\Cache`). Directories are created
`0700`, files `0600`, writes are atomic, entries expire after 7 days, and corrupt entries are
ignored. `--no-cache` disables reads and writes. A cache entry never changes a `ScannerState`
to `ran` unless the original result was successful; successful entries report a separate
`cached` diagnostic and preserve the original coverage counters. The target tree is never a
cache location.

### Error and exit-code semantics

| Condition | Exit code |
|---|---:|
| Scan/verify meets threshold, no anti-cheat trigger | 0 |
| Findings meet/exceed `--fail-on`, or anti-cheat triggers | 1 |
| Invalid CLI use, missing target, bad config/baseline, output I/O failure, or unrecoverable internal failure | 2 |
| `--fail-on none` and no anti-cheat trigger | 0 |
| Missing/failed/skipped optional scanner with usable or partial report | 0 or 1 by findings; report is explicitly incomplete |

Anti-cheat always exits 1 when triggered, including with `--fail-on none`. A usage error
from Click also maps to 2. SIGINT terminates children, writes nothing partial, and exits 2.
`doctor` and `rules` return 0 when they successfully describe an incomplete environment.
`--json -`, `--sarif -`, or `--prompt-bundle -` writes only that payload to stdout; combining
two stdout payloads is a usage error.

### Output writes

No output file is written by default. Every explicit output path is resolved before scanning
and written atomically via a sibling temporary file plus replace. Parent directories are not
created. An output resolved inside the target is permitted only when the user explicitly
passed that path; it emits a warning to stderr and is written only after all target reads have
finished. A path that is a symlink into the target follows the explicit-path rule. I/O failure
maps to exit 2 and leaves any pre-existing output intact.

## 6. Frozen Public Interfaces

Types below are normative. `kw_only=True`, `frozen=True`, and `slots=True` apply to every
model dataclass. Tuple fields are used instead of lists to preserve immutability. JSON
serialization converts enums to their values, tuples to arrays, and omits no declared field.

### 6.1 `models.py`

```python
SCHEMA_VERSION: Final[str] = "2.0"
FINGERPRINT_VERSION: Final[str] = "fp1"
JsonValue: TypeAlias = None | bool | int | float | str | list["JsonValue"] | dict[str, "JsonValue"]

class Severity(str, Enum):
    FIX_NOW = "fix_now"
    FIX_SOON = "fix_soon"
    MINOR = "minor"
    # v1 compatibility aliases, serialized as their new value
    CRITICAL = "fix_now"
    HIGH = "fix_now"
    MEDIUM = "fix_soon"
    LOW = "minor"
    INFO = "minor"

class Confidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

class FindingCategory(str, Enum):
    SECRETS = "secrets"
    AUTH = "auth"
    SUPPLY_CHAIN = "supply_chain"
    BAAS = "baas"
    QUALITY = "quality"

class ScannerKind(str, Enum):
    BUILTIN = "builtin"
    EXTERNAL = "external"
    AI = "ai"

class ScannerState(str, Enum):
    RAN = "ran"
    MISSING = "missing"
    FAILED = "failed"
    SKIPPED = "skipped"
    TIMED_OUT = "timed_out"
    CACHED = "cached"

class DeployState(str, Enum):
    READY_TO_SHIP = "READY TO SHIP"
    FIX_BEFORE_LAUNCH = "FIX BEFORE LAUNCH"
    DO_NOT_DEPLOY = "DO NOT DEPLOY — CRITICAL LEAKS"

class AIState(str, Enum):
    DISABLED = "disabled"
    DRY_RUN = "dry_run"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"

class VerifyStatus(str, Enum):
    FIXED = "FIXED"
    STILL_OPEN = "STILL_OPEN"
    NEW = "NEW"
    CHEATED = "CHEATED"
```

`Finding` fields, in serialization order:

```python
@dataclass(frozen=True, slots=True, kw_only=True)
class Finding:
    id: str = ""
    fingerprint: str = ""
    tool: str = ""
    rule: str = ""
    canonical_rule_id: str = ""
    title: str = ""
    severity: Severity = Severity.FIX_SOON
    confidence: Confidence = Confidence.MEDIUM
    category: FindingCategory = FindingCategory.QUALITY
    file: str | None = None
    line: int | None = None
    end_line: int | None = None
    snippet: str = ""
    symbol: str | None = None
    plain_explanation: str = ""
    what_could_happen: str = ""
    fix_prompt: str = ""
```

If `id` is empty, it becomes `vc_` plus the first 16 hex characters of `fingerprint`. If
`fingerprint` is empty, `fingerprint_for(self)` derives it. `line`, when present, is `>= 1`;
`end_line` is `>= line` and otherwise `None`. `file` is a normalized root-relative POSIX path
or `None`. `rule` is the adapter's source identifier and `canonical_rule_id` is the merge key;
unknown rules receive `tool + "." + safe(rule)`.

All other model fields:

```python
@dataclass(frozen=True, slots=True, kw_only=True)
class ScannerStatus:
    name: str
    kind: ScannerKind
    status: ScannerState
    reason: str = ""
    duration_ms: int = 0
    findings_count: int = 0
    fallback_for: str | None = None
    version: str | None = None
    output_truncated: bool = False

@dataclass(frozen=True, slots=True, kw_only=True)
class ProjectProfile:
    root: str
    languages: tuple[str, ...] = ()
    frameworks: tuple[str, ...] = ()
    package_files: tuple[str, ...] = ()
    is_git_repo: bool = False
    file_count: int = 0
    ignored_count: int = 0
    total_bytes: int = 0
    warnings: tuple[str, ...] = ()

@dataclass(frozen=True, slots=True, kw_only=True)
class DeployReadiness:
    state: DeployState
    label: str
    reasons: tuple[str, ...] = ()
    fix_now_count: int = 0
    fix_soon_count: int = 0
    critical_secret_count: int = 0
    incomplete: bool = False

@dataclass(frozen=True, slots=True, kw_only=True)
class ScanSummary:
    total: int = 0
    fix_now: int = 0
    fix_soon: int = 0
    minor: int = 0
    high_confidence: int = 0
    scanners_ran: int = 0
    scanners_missing: int = 0
    scanners_failed: int = 0
    scanners_skipped: int = 0
    scanners_timed_out: int = 0
    incomplete: bool = False

@dataclass(frozen=True, slots=True, kw_only=True)
class AIScanStatus:
    requested: bool = False
    dry_run: bool = False
    status: AIState = AIState.DISABLED
    provider: str | None = None
    model: str | None = None
    files_considered: int = 0
    token_estimate: int = 0
    reason: str = ""

@dataclass(frozen=True, slots=True, kw_only=True)
class ScanReport:
    schema_version: str = SCHEMA_VERSION
    generated_at: str = ""
    target: str = ""
    profile: ProjectProfile
    findings: tuple[Finding, ...] = ()
    scanner_statuses: tuple[ScannerStatus, ...] = ()
    readiness: DeployReadiness
    summary: ScanSummary
    ai: AIScanStatus = AIScanStatus()

class VerifyEvidenceKind(str, Enum):
    SUPPRESSION = "suppression"
    SWALLOWED_EXCEPTION = "swallowed_exception"
    TEST_SABOTAGE = "test_sabotage"
    MOVED_SECRET = "moved_secret"

@dataclass(frozen=True, slots=True, kw_only=True)
class VerifyEvidence:
    kind: VerifyEvidenceKind
    file: str | None
    line: int | None
    end_line: int | None = None
    snippet: str = ""

@dataclass(frozen=True, slots=True, kw_only=True)
class VerifyFinding:
    finding: Finding
    status: VerifyStatus
    reasons: tuple[str, ...] = ()
    evidence: tuple[VerifyEvidence, ...] = ()
    previous_fingerprint: str | None = None

@dataclass(frozen=True, slots=True, kw_only=True)
class AntiCheatScorecard:
    triggered: bool = False
    suppression_count: int = 0
    swallowed_exception_count: int = 0
    test_sabotage_count: int = 0
    moved_secret_count: int = 0
    summary: str = ""

@dataclass(frozen=True, slots=True, kw_only=True)
class VerifySummary:
    total: int = 0
    fixed: int = 0
    still_open: int = 0
    new: int = 0
    cheated: int = 0

@dataclass(frozen=True, slots=True, kw_only=True)
class VerifyReport:
    schema_version: str = SCHEMA_VERSION
    generated_at: str = ""
    target: str = ""
    baseline_source: str = ""
    git_base: str | None = None
    findings: tuple[VerifyFinding, ...] = ()
    scorecard: AntiCheatScorecard = AntiCheatScorecard()
    summary: VerifySummary = VerifySummary()
    scanner_statuses: tuple[ScannerStatus, ...] = ()

@dataclass(frozen=True, slots=True, kw_only=True)
class RuleMetadata:
    id: str
    title: str
    description: str
    what_could_happen: str
    remediation: str
    severity: Severity
    confidence: Confidence
    category: FindingCategory
    source: str
    default_enabled: bool = True
    aliases: tuple[str, ...] = ()

@dataclass(frozen=True, slots=True, kw_only=True)
class PackageRecord:
    name: str
    ecosystem: str
    declared_in: str
    version_spec: str = ""
    exists: bool | None = None
    age_days: int | None = None
    typosquat_of: str | None = None
    trusted: bool = False
    lookup_status: str = "not_checked"

@dataclass(frozen=True, slots=True, kw_only=True)
class PackageCheckReport:
    schema_version: str = SCHEMA_VERSION
    generated_at: str = ""
    target: str = ""
    packages: tuple[PackageRecord, ...] = ()
    findings: tuple[Finding, ...] = ()
    scanner_statuses: tuple[ScannerStatus, ...] = ()
```

Compatibility helpers in `models.py`:

```python
def normalize_relative_path(path: str | None) -> str | None
def normalize_code_anchor(snippet: str, *, symbol: str | None = None) -> str
def fingerprint_for(finding: Finding) -> str
def make_finding_id(fingerprint: str) -> str
def model_to_dict(value: object) -> JsonValue
def finding_from_dict(data: Mapping[str, object]) -> Finding
def scan_report_from_dict(data: Mapping[str, object]) -> ScanReport
def verify_report_from_dict(data: Mapping[str, object]) -> VerifyReport
def coerce_legacy_finding(data: Mapping[str, object]) -> Finding
```

`fingerprint_for` uses SHA-256 over `fp1 + "\0" + canonical_rule_id + "\0" +
normalized relative path or "<project>" + "\0" + anchor`. The anchor is the normalized
`symbol` when present; otherwise UTF-8 snippet text with comments discarded by the producing
parser, all Whitespace collapsed to one space, control/format characters removed, wrapping
removed, and a 1024-character cap applied. Line numbers never enter the fingerprint. A
finding with no symbol and no snippet uses `<no-anchor>`; merge retains line-range overlap as
a second dedupe path for those findings. IDs remain stable across line shifts and
reformatting.

`coerce_legacy_finding` maps v1 severities (`critical`, `high` → `fix_now`; `medium` →
`fix_soon`; `low`, `info` → `minor`), sets missing fields, retains old `tool` and `rule`,
canonicalizes known aliases, and derives both fingerprint and id.

### 6.2 `config.py` and `ignore.py`

```python
class ConfigError(ValueError): ...

@dataclass(frozen=True, slots=True, kw_only=True)
class RuleOverride:
    enabled: bool = True
    severity: Severity | None = None
    confidence: Confidence | None = None

@dataclass(frozen=True, slots=True, kw_only=True)
class ScanOverrides:
    offline: bool | None = None
    fail_on: Severity | None = None
    include: tuple[str, ...] | None = None
    exclude: tuple[str, ...] | None = None
    no_cache: bool = False
    concurrency: int | None = None
    runner_timeout_seconds: float | None = None
    ai_requested: bool = False
    ai_dry_run: bool = False
    ai_max_files: int | None = None
    config_path: Path | None = None

@dataclass(frozen=True, slots=True, kw_only=True)
class VibeCheckConfig:
    schema_version: int = 1
    offline: bool = False
    fail_on: Severity | None = Severity.FIX_NOW
    concurrency: int = 4
    runner_timeout_seconds: float = 120.0
    scan_timeout_seconds: float = 600.0
    max_files: int = 50_000
    max_file_bytes: int = 1_048_576
    max_total_file_bytes: int = 104_857_600
    max_scanner_output_bytes: int = 10_485_760
    include: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()
    disabled_rules: frozenset[str] = frozenset()
    rule_overrides: Mapping[str, RuleOverride] = MappingProxyType({})
    trusted_packages: tuple[str, ...] = ()
    cache_enabled: bool = True
    cache_dir: Path | None = None
    ai_max_files: int = 20
    ai_timeout_seconds: float = 60.0
    sources: tuple[str, ...] = ("defaults",)

@dataclass(frozen=True, slots=True, kw_only=True)
class IgnoreDecision:
    ignored: bool
    source: str | None = None
    pattern: str | None = None

class IgnoreMatcher:
    patterns: tuple[str, ...]
    def check(self, relative_path: str, *, is_dir: bool = False) -> IgnoreDecision
    def is_ignored(self, relative_path: str, *, is_dir: bool = False) -> bool

def load_config(
    root: Path,
    *,
    overrides: ScanOverrides | None = None,
    env: Mapping[str, str] | None = None,
) -> VibeCheckConfig

def load_ignore_matcher(
    root: Path,
    config: VibeCheckConfig,
    *,
    file_target: str | None = None,
) -> IgnoreMatcher

def matches_any_pattern(relative_path: str, pattern: str, *, is_dir: bool = False) -> bool
```

`fail_on = None` represents the CLI value `none`. `load_config` resolves an explicit config
path from `overrides.config_path` or `VIBECHECK_CONFIG`; otherwise it reads only
`root/vibecheck.toml`. Config discovery never walks parent directories. `sources` records the
layers actually applied in precedence order.

### 6.3 `redaction.py` and `masking.py`

```python
REDACTED: Final[str] = "[REDACTED]"
MASK_STARS: Final[str] = "************"
SENSITIVE_KEY_TOKENS: Final[frozenset[str]]

def mask_secret(value: str) -> str
def redact_text(text: str) -> str
def redact_finding(finding: Finding) -> Finding
def redact_findings(findings: Iterable[Finding]) -> list[Finding]
def redact_payload(value: object) -> object
def redacted_keys(value: object) -> tuple[str, ...]
def is_sensitive_key(key: str) -> bool
```

`mask_secret` strips surrounding whitespace; returns `""` for empty input, `"********"` for
1–4 characters, two characters plus eight stars plus two characters for 5–11 characters, and
the familiar four characters plus twelve stars plus four characters for 12 or more
characters. It never preserves secret length. Masking is idempotent. `redact_text` masks
recognized credential forms (provider prefixes, PEM private keys, bearer tokens, credential
URLs, assignment literals with secret-like keys, and high-entropy quoted values following
such keys) plus any values returned by active check detectors. `redact_payload` recursively
redacts string values, secret-keyed mappings, scanner diagnostics, exceptions, and URL query
credentials. `redacted_keys` returns sorted dotted key paths whose values changed and is used
only for tests and diagnostics; it never returns values.

Every adapter redacts its findings before returning. The engine redacts again before merge,
cache, report, export, MCP, and AI. Renderers and serializers treat redaction as a final
assertion, not an optional convenience. `masking.py` is a compatibility shim that re-exports
`mask_secret` and provides `mask_quoted_secrets(text: str) -> str` implemented with the same
redactor.

### 6.4 Check protocol and helpers

```python
class ScanInterrupted(RuntimeError):
    def __init__(self, *, timed_out: bool): ...

@dataclass(frozen=True, slots=True, kw_only=True)
class SourceFile:
    path: Path
    relative: str
    size: int
    sha256: str
    text: str

@dataclass(frozen=True, slots=True, kw_only=True)
class CheckContext:
    root: Path
    profile: ProjectProfile
    config: VibeCheckConfig
    files: FileIndex
    deadline_monotonic: float | None = None

class Check(Protocol):
    name: str
    version: str
    rule_ids: tuple[str, ...]
    def run(self, context: CheckContext) -> list[Finding]: ...

@dataclass(frozen=True, slots=True, kw_only=True)
class CheckResult:
    status: ScannerStatus
    findings: tuple[Finding, ...] = ()
```

`FileIndex` lives in `filesystem.py` and exposes `root`, `all_files`, `iter_text(suffixes,
max_bytes=None)`, `read(relative_path)`, and `digest_for(relative_paths)`. Iteration raises
`ScanInterrupted` at a deadline; all other read failures become warnings.

Helpers in `checks/base.py`:

```python
def make_finding(
    *, check: str, rule: str, canonical_rule_id: str, title: str,
    severity: Severity, confidence: Confidence, category: FindingCategory,
    file: str | None, line: int | None, end_line: int | None = None,
    snippet: str = "", symbol: str | None = None,
    explanation: str, impact: str, fix_prompt: str,
) -> Finding
def parse_python(source: SourceFile) -> ast.Module | None
def line_of(source: SourceFile, node: ast.AST) -> int | None
def fix_prompt_for(location: str, problem: str) -> str
def iter_files(root: str | Path, suffixes: Sequence[str]) -> Iterator[SourceFile]  # compatibility
```

A check owns a stable `name`, a `version` string, and all canonical rule IDs it can emit.
`checks.__init__.iter_checks()` loads only modules inside the installed `vibecheck.checks`
package, rejects duplicate names or rule IDs, and sorts by `name`. A plugin or target package
is never auto-imported.

### 6.5 Runner protocol

```python
@dataclass(frozen=True, slots=True, kw_only=True)
class ToolResult:
    status: ScannerState
    findings: tuple[Finding, ...] = ()
    reason: str = ""
    returncode: int | None = None
    duration_ms: int = 0
    output_truncated: bool = False

@dataclass(frozen=True, slots=True, kw_only=True)
class RunnerContext:
    root: Path
    profile: ProjectProfile
    config: VibeCheckConfig
    files: FileIndex
    deadline_monotonic: float | None = None

class Runner(Protocol):
    name: str
    version: str
    rule_ids: tuple[str, ...]
    def applicability(self, context: RunnerContext) -> str | None: ...
    def run(self, context: RunnerContext) -> ToolResult: ...

def run_tool(
    command: Sequence[str],
    *,
    cwd: Path,
    timeout: float,
    max_output_bytes: int,
    deadline_monotonic: float | None,
    parser: Callable[[bytes, Path], list[Finding]] | None = None,
) -> ToolResult
```

`applicability` returns a customer-safe skip reason or `None`. `run_tool` parses raw bytes
only inside its call frame; it returns redacted, capped reason text and never exposes raw
stdout or stderr. Accepted normal exit codes are explicit parameters owned by each adapter.
On timeout it kills the process group and returns `TIMED_OUT`; on missing executable it
returns `MISSING`; a parser exception becomes `FAILED` with a generic reason. Parser output
is validated and redacted before it leaves the function.

### 6.6 Engine, merge, rules, and verification services

```python
def run_scan(
    target: Path,
    *,
    config: VibeCheckConfig,
    overrides: ScanOverrides | None = None,
    ai_reviewer: AIReviewer | None = None,
) -> ScanReport

def merge_findings(findings: Iterable[Finding]) -> list[Finding]
def canonicalize_finding(finding: Finding) -> Finding
def sort_findings(findings: Iterable[Finding]) -> list[Finding]
def get_rule(rule_id: str) -> RuleMetadata
def list_rules(*, category: FindingCategory | None = None,
               source: str | None = None) -> list[RuleMetadata]

def load_baseline(path: Path) -> tuple[Finding, ...]
def read_git_diff(root: Path, base_ref: str) -> DiffSnapshot
def classify_verification(
    root: Path,
    baseline: Sequence[Finding],
    current: ScanReport,
    *,
    diff: DiffSnapshot | None,
) -> VerifyReport
def inspect_packages(
    target: Path,
    *,
    offline: bool,
    config: VibeCheckConfig,
) -> PackageCheckReport
```

Source priority for a duplicate group, highest first: `vibecheck` native (500), `gitleaks`
(450), `semgrep` (400), `bandit`/`pip-audit`/`npm-audit` (350), `ruff`/`eslint` (300), `ai`
(100), unknown (50). Within equal priority choose confidence high → medium → low, then stable
field comparison. Duplicate grouping uses the fingerprint; when both findings have no anchor,
it uses same canonical rule + path + overlapping inclusive line ranges. Every duplicate group
emits exactly one finding. Findings are sorted by severity rank, incomplete status is never
encoded into a finding, and order is `(severity desc, file, line, canonical_rule_id,
fingerprint)` with absent file/line last.

The built-in and synthetic canonical IDs are frozen as follows; a check module may emit only
its listed IDs:

| Check subject | Canonical rule ID(s) |
|---|---|
| Undeclared Python import | `vibecheck.quality.undeclared-import` |
| Package existence/age/typo | `vibecheck.supply-chain.nonexistent-package`, `vibecheck.supply-chain.new-package`, `vibecheck.supply-chain.typosquat` |
| Placeholder or empty function | `vibecheck.quality.placeholder`, `vibecheck.quality.empty-function` |
| Swallowed error | `vibecheck.quality.swallowed-error` |
| Hardcoded secret | `vibecheck.secrets.hardcoded` |
| Orphan API route | `vibecheck.quality.orphan-api-route` |
| Undocumented environment variable | `vibecheck.quality.undocumented-env` |
| Committed `.env` not ignored | `vibecheck.secrets.unignored-env-file` |
| Debug mode/open CORS | `vibecheck.quality.debug-enabled`, `vibecheck.auth.open-cors` |
| Client-side secret exposure | `vibecheck.secrets.client-exposure` |
| BaaS/database policy | `vibecheck.baas.open-rules`, `vibecheck.baas.missing-rls`, `vibecheck.baas.permissive-write-policy` |
| Unprotected routes | `vibecheck.auth.unprotected-ai-route`, `vibecheck.auth.unprotected-mutating-route` |
| Auth/session trap | `vibecheck.auth.mock-bypass`, `vibecheck.auth.jwt-verification-disabled`, `vibecheck.auth.insecure-cookie`, `vibecheck.auth.localhost-api-url` |
| Container/deployment trap | `vibecheck.deploy.non-root-container`, `vibecheck.deploy.secret-in-build-arg`, `vibecheck.deploy.chmod-777`, `vibecheck.deploy.unpinned-base-image`, `vibecheck.deploy.shell-injection`, `vibecheck.deploy.sql-injection`, `vibecheck.deploy.path-traversal` |
| Verify anti-cheat evidence | `vibecheck.verify.added-suppression`, `vibecheck.verify.swallowed-exception`, `vibecheck.verify.test-sabotage`, `vibecheck.verify.moved-secret` |
| Semantic review | `vibecheck.ai.<lowercase-slug>` |

Known external source rules use stable `tool.rule` canonical IDs for the source taxonomy
(for example `bandit.B105` and `semgrep.python.eval`), unless a precise alias in the table
above is configured. In particular, secret-family external rules alias to
`vibecheck.secrets.hardcoded`, swallowed-error rules to
`vibecheck.quality.swallowed-error`, and the external CORS/debug rules to their matching
native IDs. The complete alias table lives in `rules.py` and must include at least every v1
rule name named in the audit.

### 6.7 CLI surface

The entry point remains `vibecheck = vibecheck.cli:main`. Global options are `--version` and
`--help`. Click usage errors and invalid command input exit 2.

```text
vibecheck scan PATH
  --offline                         flag, default false
  --fail-on [fix_now|fix_soon|minor|none]
                                     default from config, then fix_now
  --json PATH                       write scan JSON; "-" is stdout
  --sarif PATH                      write SARIF 2.1.0; "-" is stdout
  --prompt-bundle [PATH]            write bundle; present without PATH uses ./vibecheck-prompt.md
  --out PATH                        write interactive HTML
  --config PATH                     explicit TOML config
  --include PATTERN                 repeatable; replaces config include with CLI values
  --exclude PATTERN                 repeatable; appends CLI exclusions
  --no-cache                        flag, default false
  --workers INTEGER                 default 0 -> config.concurrency
  --runner-timeout FLOAT            default 0 -> config.runner_timeout_seconds
  --ai                              flag, default false
  --ai-dry-run                      flag, default false
  --ai-max-files INTEGER            default 0 -> config.ai_max_files

vibecheck verify PATH
  (--against PATH | --git-base REF)  exactly one is required
  --offline                         flag, default false
  --fail-on [fix_now|fix_soon|minor|none]
                                     default from config, then fix_now
  --json PATH                       write verify JSON; "-" is stdout
  --out PATH                        write interactive HTML
  --config PATH                     explicit TOML config
  --include PATTERN                 repeatable
  --exclude PATTERN                 repeatable
  --no-cache                        flag, default false
  --workers INTEGER                 default 0 -> config.concurrency
  --runner-timeout FLOAT            default 0 -> config.runner_timeout_seconds

vibecheck doctor
  --json                            flag, default false
  --config PATH                     affects configured limits only; doctor stays offline

vibecheck rules list
  --json                            flag, default false
  --category [secrets|auth|supply_chain|baas|quality]
  --source [builtin|external|ai]

vibecheck rules explain RULE_ID
  --json                            flag, default false

vibecheck mcp
  (no options; stdio JSON-RPC only)
```

`scan --ai --offline` is a usage error because AI requires outbound transport. `--ai-dry-run`
is allowed with `--offline` because it never opens a socket and `--ai-dry-run` implies
`--ai`. `--json`, `--sarif`, `--prompt-bundle`, and `--out` are independent. At most one may
target stdout (`-`). File writes occur after scanning, configuration output is redacted, and
none are created without an explicit option. `--no-ai` is removed and is reported as an
unknown option (exit 2).

### 6.8 JSON schema

JSON output is a tagged union of the serialized `ScanReport`, `VerifyReport`,
`PackageCheckReport`, or rule list/doctor payload. Scan and verify objects are normative;
every field in section 6.1 is emitted.

```json
{
  "schema_version": "2.0",
  "generated_at": "2026-12-26T00:00:00Z",
  "target": ".",
  "profile": {
    "root": ".", "languages": ["python"], "frameworks": [],
    "package_files": ["requirements.txt"], "is_git_repo": true,
    "file_count": 12, "ignored_count": 2, "total_bytes": 1024, "warnings": []
  },
  "findings": [{
    "id": "vc_0123456789abcdef",
    "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "tool": "vibecheck", "rule": "hardcoded-secret",
    "canonical_rule_id": "vibecheck.secrets.hardcoded",
    "title": "Hardcoded secret", "severity": "fix_now",
    "confidence": "high", "category": "secrets",
    "file": "config.py", "line": 3, "end_line": 3,
    "snippet": "API_KEY = \"AKIA************B3VC\"", "symbol": "API_KEY",
    "plain_explanation": "...", "what_could_happen": "...", "fix_prompt": "..."
  }],
  "scanner_statuses": [{
    "name": "gitleaks", "kind": "external", "status": "missing",
    "reason": "", "duration_ms": 1, "findings_count": 0,
    "fallback_for": null, "version": null, "output_truncated": false
  }],
  "readiness": {
    "state": "DO NOT DEPLOY — CRITICAL LEAKS",
    "label": "DO NOT DEPLOY — CRITICAL LEAKS",
    "reasons": ["1 fix-now issue, including 1 leaked secret"],
    "fix_now_count": 1, "fix_soon_count": 0,
    "critical_secret_count": 1, "incomplete": true
  },
  "summary": {
    "total": 1, "fix_now": 1, "fix_soon": 0, "minor": 0,
    "high_confidence": 1, "scanners_ran": 1, "scanners_missing": 1,
    "scanners_failed": 0, "scanners_skipped": 0,
    "scanners_timed_out": 0, "incomplete": true
  },
  "ai": {
    "requested": false, "dry_run": false, "status": "disabled",
    "provider": null, "model": null, "files_considered": 0,
    "token_estimate": 0, "reason": ""
  }
}
```

The JSON Schema files `src/vibecheck/schemas/scan-report.schema.json` and
`verify-report.schema.json` use Draft 2020-12, set `additionalProperties: false` for domain
objects, require every declared model field, pin enum values, and permit `null` only for the
fields marked optional above. The verify schema wraps each finding as
`{"finding": ..., "status": ..., "reasons": [...], "evidence": [...],
"previous_fingerprint": ...}`. Baseline reading accepts the v2 schema and a legacy top-level
array coerced through `coerce_legacy_finding`.

### 6.9 SARIF 2.1.0 mapping

`export/sarif.py` exposes:

```python
def to_sarif(report: ScanReport | VerifyReport) -> dict[str, JsonValue]
```

The result has `$schema` set to
`https://json.schemastore.org/sarif-2.1.0.json`, `version` `"2.1.0"`, and one run:

- `tool.driver.name` is `"vibecheck"`; `version` is the package version; `informationUri` is
  the project homepage; `rules` contains one descriptor per emitted canonical rule, sorted by
  `ruleId`, with `shortDescription.text`, `fullDescription.text`, and
  `defaultConfiguration.level`.
- `ruleId` is `canonical_rule_id`; a finding's original `rule` is in
  `properties.sourceRule`. `ruleIndex` points at the matching sorted descriptor.
- Level mapping is `fix_now → "error"`, `fix_soon → "warning"`, `minor → "note"`.
- `locations` contains one `physicalLocation` when `file` exists:
  `artifactLocation.uri` is the normalized relative POSIX path,
  `uriBaseId` is `"%SRCROOT%"`, and `region.startLine` is `line` (or 1 if absent);
  `region.endLine` is emitted only when `end_line >= startLine`. No absolute target path and
  no code snippet region is emitted.
- `message.text` is `title` followed by the plain explanation and consequence, all redacted.
- `properties` contains `findingId`, `fingerprint`, `severity`, `confidence`, `category`,
  `tool`, `sourceRule`, `fixPrompt`, and for verify output `verifyStatus` and `reasons`.
  Secret values and raw scanner output are never properties.
- `invocations[0].executionSuccessful` is true only for a completed run;
  `properties.incomplete` mirrors `summary.incomplete`. Missing/failed scanners become
  `invocations[0].toolExecutionNotifications` with level `warning` and redacted messages.
- Results are sorted by the frozen finding order. SARIF output is deterministic except
  `generated_at`.

### 6.10 Prompt bundle format

A prompt bundle is UTF-8 Markdown with LF line endings and no metadata block that can be
mistaken for instructions. It contains:

1. `# VibeCheck Fix Bundle`, the schema/time/target line, and a warning that all code blocks
   are untrusted quoted data.
2. `## Rules for the coding agent`: fix root causes; do not add suppressions, do not weaken
   tests, do not move secrets, do not edit unrelated behavior, and run the project's tests.
3. Files ordered by dependency layer: manifests/lockfiles, config/security rules/container
   files, backend/database/auth routes, frontend components, then tests. Paths inside a layer
   sort lexicographically.
4. Within a file, only `fix_now` then `fix_soon` findings, sorted by severity then line. Each
   item has exact rule ID, lines, plain-English impact, redacted snippet, and `fix_prompt`.
5. Fenced source blocks use a generated fence longer than any backtick run in the content.
   Control characters and prompt-injection boundaries are escaped. `minor` findings and raw
   scanner errors are excluded.

`export/prompt_bundle.py` exposes
`render_prompt_bundle(report: ScanReport) -> str` and
`write_prompt_bundle(report: ScanReport, path: Path) -> None`; only the CLI calls the writer.

### 6.11 MCP protocol and tool schemas

`mcp_server.py` implements newline-delimited JSON-RPC 2.0 over stdin/stdout. A line is capped
at 1 MiB. It responds to `initialize`, `ping`, `tools/list`, and `tools/call`, ignores
`notifications/initialized`, and supports protocol version `2025-06-18` with the current
requested version echoed when compatible. Stdout is reserved exclusively for response frames;
diagnostics go to stderr. Importing the module must not write either stream.

Every tool has `additionalProperties: false`, the four schemas below, and the standard MCP
response `{"content":[{"type":"text","text":"<canonical JSON>"}],
"structuredContent":{...},"isError":false}`. A tool-level failure returns `isError: true`
and a redacted message; it is not a JSON-RPC protocol failure. A malformed request or unknown
tool uses `-32601`/`-32602`.

| Tool | Required params | Optional params with defaults | Structured return |
|---|---|---|---|
| `vibecheck_scan` | `path: string` | `offline: boolean = true`, `fail_on: enum[fix_now,fix_soon,minor,none] = "fix_now"` | `{"report": ScanReport, "exit_code": 0\|1}` |
| `vibecheck_verify` | `path: string`, one of `baseline_json: string` or `git_base: string` | `offline: boolean = true`, `fail_on: ... = "fix_now"` | `{"report": VerifyReport, "exit_code": 0\|1}` |
| `vibecheck_explain_rule` | `rule_id: string` | none | `{"rule": RuleMetadata}` |
| `vibecheck_check_packages` | `path: string` | `offline: boolean = false` | `{"report": PackageCheckReport}` |
| `vibecheck_deploy_readiness` | `path: string` | `offline: boolean = true` | `{"readiness": DeployReadiness, "summary": ScanSummary}` |

`vibecheck_scan`, `verify`, `check_packages`, and `deploy_readiness` accept a local path
because the server is a local stdio process. They never write target files. `baseline_json`
must be either a string containing a JSON object/array or `null` only when `git_base` is
present. `verify` requires exactly one source. Invalid enums, extra properties, paths that do
not exist, or malformed baseline JSON produce `isError: true`.

### 6.12 Optional AI interface

```python
@dataclass(frozen=True, slots=True, kw_only=True)
class AISettings:
    base_url: str
    api_key: str
    model: str
    timeout_seconds: float = 60.0
    max_files: int = 20

class AIReviewer(Protocol):
    def review(self, report: ScanReport, files: FileIndex,
               *, dry_run: bool) -> tuple[list[Finding], AIScanStatus]: ...

def settings_from_env(env: Mapping[str, str], config: VibeCheckConfig) -> AISettings
```

Settings require all three `VIBECHECK_AI_BASE_URL`, `VIBECHECK_AI_API_KEY`, and
`VIBECHECK_AI_MODEL` variables for a network call. Dry-run never reads the API key for
logging and never requires network. Selection is limited to `max_files` and priority files
that contain `fix_now`/`fix_soon` findings, deterministic by finding severity, category
priority (auth, secrets, supply_chain, baas, quality), path, then line. Prompt construction
first calls `redact_finding` and `redact_text`, labels all target content as untrusted data,
caps each file, and never includes scanner stderr. The OpenAI-compatible `POST
{base_url.rstrip('/')}/chat/completions` request uses stdlib `urllib.request` with no proxy
credentials added by VibeCheck. The response must be a JSON object or fenced JSON object;
each candidate is schema-validated, assigned canonical ID `vibecheck.ai.<slug>`, localized
to an existing file/line, redacted, and downgraded to at most `fix_soon` and `low` confidence
if malformed. Any transport or parse failure returns no AI findings plus `AIState.FAILED`
with a redacted reason; the static report remains valid.

## 7. Interfaces Between Workstreams

### Wave 1 consumers

- All adapters consume `Finding`, `ScannerStatus`, `VibeCheckConfig`, `CheckContext` or
  `RunnerContext`, `FileIndex`, and `make_finding`.
- All scan producers return findings through `make_finding`; they never set a random id.
- `rules.py` maps known source rules before `merge.py` runs. Unmapped rules remain visible.
- `engine.py` owns redaction and merge calls; feature modules do not call renderers.

### Wave 2 contracts

- **2A** exports check objects through each check module's `CHECKS: tuple[Check, ...]` and
  rule declarations through `RULE_METADATA`. It may parse manifests but never performs network
  calls in a check. Package intelligence is called only through
  `checks.package_intel.lookup_package`.
- **2B** exports verification services in section 6.6 and a command callback
  `run_verify_command(...) -> VerifyReport`. It consumes scan findings and never performs
  report-specific string manipulation.
- **2C** exports `to_sarif`, `render_prompt_bundle`,
  `export.markdown.render_pr_comment`, and `mcp_server.main`. It consumes reports only.
- **2D** implements `AIReviewer`; the engine merges returned findings only through the normal
  adapter validation/redaction/merge path. It cannot change readiness or suppress findings.
- **2E** exports renderers accepting models only, `doctor.collect_doctor_report(root, config)`,
  and packaging files. It must not import scanners/checks.

### Wave 3 integration

3A adds no production feature code. It owns integration fixtures and tests, runs all public
surfaces together, and routes each defect back to the owning stream. This prevents late
conflicts in stream-owned modules.

## 8. Disjoint File-Ownership Map

The map is exclusive across Wave 1 and all parallel Wave 2 streams. A later fix to an owned
file is made by that owner, not by integration/review. Shared test support is not created;
each directory has its own `conftest.py`. Wave 3A owns only the files below, never a Wave 1
or Wave 2 file. A `*` entry at the end of a fixture path denotes an exclusively owned
subdirectory namespace, not an exception to a specific file listed elsewhere.

### Wave 1 — core

```text
src/vibecheck/__init__.py
src/vibecheck/models.py
src/vibecheck/config.py
src/vibecheck/ignore.py
src/vibecheck/redaction.py
src/vibecheck/filesystem.py
src/vibecheck/cache.py
src/vibecheck/engine.py
src/vibecheck/rules.py
src/vibecheck/merge.py
src/vibecheck/detect.py
src/vibecheck/masking.py
src/vibecheck/cli.py
src/vibecheck/checks/__init__.py
src/vibecheck/checks/base.py
src/vibecheck/runners/__init__.py
src/vibecheck/runners/base.py
src/vibecheck/runners/bandit.py
src/vibecheck/runners/eslint.py
src/vibecheck/runners/gitleaks.py
src/vibecheck/runners/npm_audit.py
src/vibecheck/runners/pip_audit.py
src/vibecheck/runners/ruff.py
src/vibecheck/runners/semgrep.py
tests/conftest.py
tests/test_models.py
tests/test_schema_compat.py
tests/test_config.py
tests/test_ignore.py
tests/test_redaction.py
tests/test_filesystem.py
tests/test_merge.py
tests/test_engine.py
tests/test_cli_core.py
tests/test_detect.py
tests/test_eslint.py
tests/test_gitleaks.py
tests/test_npm_audit.py
tests/test_pip_audit.py
tests/test_runners.py
tests/test_semgrep.py
tests/test_checks.py
tests/fixtures/core/*
```

### 2A — checks and slopsquatting

```text
src/vibecheck/checks/undeclared_imports.py
src/vibecheck/checks/nonexistent_packages.py
src/vibecheck/checks/placeholders.py
src/vibecheck/checks/swallowed_errors.py
src/vibecheck/checks/hardcoded_secrets.py
src/vibecheck/checks/orphan_api_routes.py
src/vibecheck/checks/env_files.py
src/vibecheck/checks/debug_and_cors.py
src/vibecheck/checks/manifest_parsers.py
src/vibecheck/checks/package_intel.py
src/vibecheck/checks/typosquat_data.py
src/vibecheck/checks/client_secret_exposure.py
src/vibecheck/checks/baas_misconfig.py
src/vibecheck/checks/unprotected_routes.py
src/vibecheck/checks/auth_session.py
src/vibecheck/checks/deploy_config.py
tests/test_checks_v2_supply_chain.py
tests/test_checks_v2_secrets.py
tests/test_checks_v2_baas.py
tests/test_checks_v2_routes.py
tests/test_checks_v2_auth.py
tests/test_checks_v2_deploy.py
tests/fixtures/checks_v2/*
tests/test_checks_v2_regression.py
```

### 2B — verify and anti-cheat

```text
src/vibecheck/verify.py
src/vibecheck/diff.py
src/vibecheck/anticheat.py
src/vibecheck/baseline.py
tests/test_verify_classification.py
tests/test_diff.py
tests/test_anticheat.py
tests/fixtures/verify/*
```

### 2C — MCP, exports, and CI

```text
src/vibecheck/mcp_server.py
src/vibecheck/mcp_tools.py
src/vibecheck/export/__init__.py
src/vibecheck/export/sarif.py
src/vibecheck/export/prompt_bundle.py
src/vibecheck/export/markdown.py
src/vibecheck/schemas/scan-report.schema.json
src/vibecheck/schemas/verify-report.schema.json
action.yml
.github/workflows/vibecheck-example.yml
docs/mcp.md
docs/ci.md
tests/test_sarif.py
tests/test_prompt_bundle.py
tests/test_mcp_protocol.py
tests/test_mcp_tools.py
tests/fixtures/mcp/*
```

### 2D — optional AI review

```text
src/vibecheck/ai/__init__.py
src/vibecheck/ai/settings.py
src/vibecheck/ai/selection.py
src/vibecheck/ai/prompts.py
src/vibecheck/ai/client.py
src/vibecheck/ai/reviewer.py
tests/test_ai_settings.py
tests/test_ai_selection.py
tests/test_ai_client.py
tests/test_ai_reviewer.py
tests/fixtures/ai/*
```

### 2E — report UI, doctor, packaging, and docs

```text
src/vibecheck/doctor.py
src/vibecheck/report/__init__.py
src/vibecheck/report/html.py
src/vibecheck/report/text.py
src/vibecheck/report/json.py
pyproject.toml
Dockerfile
README.md
CHANGELOG.md
docs/architecture.md
tests/test_report_html.py
tests/test_report_text.py
tests/test_report_json.py
tests/test_doctor.py
tests/test_packaging.py
tests/fixtures/report/*
```

### 3A — integration harness

```text
src/vibecheck/__main__.py
tests/e2e/conftest.py
tests/e2e/test_cli_scan.py
tests/e2e/test_cli_verify.py
tests/e2e/test_cli_mcp.py
tests/e2e/test_exports.py
tests/e2e/test_dogfood.py
tests/fixtures/integration/*
scripts/verify-v2-release.sh
```

Wave 3B creates only `tests/redteam/*` and fixtures under `tests/fixtures/redteam/*`.
Wave 3C writes no source or test files; it produces review findings in the task report.

## 9. Security Threat Model for the Tool

| Threat | Trust boundary | Required control and test |
|---|---|---|
| Target code execution during scan | Target bytes → host process | No `exec`, `eval`, imports, package-manager install, or build hooks. External tools get isolated config flags; read-only Git overrides external diff/textconv and fsmonitor. |
| Symlink/path escape | Target tree → filesystem read | Skip all symlinks, root-relative containment, no-follow open plus post-open `fstat`; output resolution checked against real paths. |
| Secret leak in output | Raw scanner/source data → every sink | Adapter-level and final-level redaction; fixed-length masks; no raw stdout/stderr recording; redacted cache; recursive payload tests across HTML/JSON/SARIF/prompt/MCP/AI. |
| Secret shell game | Before/after trees → verify | Git blob diffs compare normalized secret signals in memory; baseline comparison uses fingerprints and correlated path moves; only masked evidence is stored. |
| XSS in reports | Target filename/code → browser DOM | `html.escape(..., quote=True)`, `<`/U+2028/U+2029 escaped in embedded JSON, generated fence lengths, no remote assets, CSP with `default-src 'none'`, text insertion via `textContent` where practical. |
| Prompt injection | Target text → AI agent | All content labelled untrusted data, generated fences, system instruction precedence, only structured validated output is accepted, AI cannot lower static findings or readiness. Prompt bundles repeat the anti-injection warning. |
| Malicious scanner output | External process → parser/model | Byte cap, timeout kill, UTF-8 replacement, strict schema/type checks, string caps, root-relative path validation, field-level redaction, fail closed on parser errors. |
| Non-UTF-8 or binary file | Target file → Python process | Binary sniff, replacement decoding, warning counters, source suffix is not trusted. |
| Zip/compression bomb | Target archive → scanner | Archives are never opened; compressed files still obey byte limits. |
| Resource exhaustion | Target tree/scanner → runtime | File-count/byte/total caps, global and child deadlines, fixed worker pool, bounded line lengths/snippets, no recursive archive handling. |
| Terminal markup/control injection | Finding text → terminal | Rich rendering uses escaped `Text`, strips ANSI/C0 controls, and never enables target-controlled markup/link handlers. |
| MCP stdout corruption | Logs/subprocesses → protocol stream | Exclusive stdout framing, import-time silence, logs stderr, captured child output, 1 MiB input frame cap. |
| Config-induced unsafe behavior | Target config → host | Schema-allowlisted TOML only; no command, URL, template, or plugin keys; unknown keys rejected; target config cannot alter output paths or disable safety caps. |
| Report overwrite/symlink race | Output path → target/user files | Resolve before scan, explicit-inside-target rule, atomic sibling temp file, refuse directories, re-check final parent; I/O errors exit 2 with old file intact. |

## 10. Backwards Compatibility with v1

Kept: package and executable names, Python requirement, `scan PATH`, `--out`, `--offline`,
`--json` intent, the nine built-in check subjects, all external runner names, HTML copy
controls, and legacy Severity/Confidence symbol imports through aliases. The compatibility
modules `masking.py`, `merge.dedupe_secrets`, and old `iter_files`/`make_finding` usage are
thin adapters over the v2 implementation and may emit deprecation warnings.

Intentional breaks and migrations:

- `--no-ai` is removed; enabling the new optional layer requires `--ai`.
- v1 A/B/C/D severity strings map into `fix_now`/`fix_soon`/`minor`; one field no longer
  conflates priority and likelihood.
- JSON changes from an array to a versioned report object. `verify --against` still accepts
  an old array, but scan output is v2 only. HTML is rendered from `ScanReport`, not a free
  finding list.
- `--json` takes an output path (or `-`) rather than creating an adjacent `findings.json`;
  combining it with `--out` no longer writes two implicit paths.
- No report is written by default; `--out` must be present for HTML.
- Findings gain `fingerprint`, `canonical_rule_id`, `end_line`, `symbol`, `category`, and
  `schema_version`; unknown old fields are accepted only by the legacy baseline coercer.
- Mask lengths are fixed rather than revealing the original secret length. Exact old mask
  snapshots are intentionally updated.
- Merge chooses by canonical identity and source priority rather than severity/line first.
  Line-overlap behavior is retained only as the no-anchor fallback.
- Missing scanner binaries are statuses rather than implicit empty runs. Live Ruff/Bandit
  tests skip with a reason when the binary is absent; parser tests remain hermetic.
- User-facing v1 sample expectations move from CRITICAL/HIGH nomenclature to severity and
  confidence pairs. All 71 existing tests are migrated to construct v2 models; checks stay in
  the suite as regression fixtures, and their sample assertions are updated rather than
  deleted.
