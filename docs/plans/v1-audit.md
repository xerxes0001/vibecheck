# VibeCheck v1 Codebase Audit

Audit date: 2026-12-26  
Repository: `/root/vibecheck`  
Branch: `v2` at commit `7f68821`  
Package version: `0.1.0` (`src/vibecheck/__init__.py:3`, `pyproject.toml:7`)

## Audit Basis and Validation Snapshot

All tracked source, test, configuration, rule, and sample files were read. The generated
`.gitignore`, `LICENSE`, `README.md`, and `pyproject.toml` were also read. Generated cache
directories (`.pytest_cache`, `__pycache__`) are not application source.

Validation commands:

- `python3 -m pytest tests -q`
  - Result: **2 failed, 69 passed in 0.19s**
  - Collection total: **71 tests**
  - Failures:
    - `tests/test_runners.py::test_ruff_runner_finds_findings_on_sample`
    - `tests/test_runners.py::test_bandit_runner_finds_findings_on_sample`
  - Both failures are environment failures: `ruff` and `bandit` are not installed, so the
    corresponding runners return no findings.
- Installed scanner probe:
  - Missing: `ruff`, `bandit`, `pip-audit`, `semgrep`, `gitleaks`, `eslint`
  - Present: `npm` at `/usr/local/bin/npm`
- CLI help and `doctor` were exercised with `PYTHONPATH=src`.

The README says the suite has 71 tests (`README.md:112-113`), which matches collection. It does
not claim all runner integration tests are environment-independent.

---

## 1. Repository Inventory

### 1.1 Source Modules

LOC below means physical lines reported by `wc -l`, including blanks, comments, and docstrings.

| File | LOC | Purpose | Public API and exact signatures |
|---|---:|---|---|
| `src/vibecheck/__init__.py` | 5 | Package version export. | `__version__ = "0.1.0"` |
| `src/vibecheck/models.py` | 42 | Shared finding and enum types. | `class Severity(str, Enum)`, `class Confidence(str, Enum)`, `@dataclass class Finding` |
| `src/vibecheck/cli.py` | 157 | Click CLI, scan orchestration, report path safety. | `main() -> None`; `doctor() -> None`; `scan(path: Path, no_ai: bool, json_output: bool, offline: bool, out_path: Path | None) -> None`; internal `_first_useful_line(stderr: str | None) -> str`; `_is_inside(candidate: Path, folder: Path) -> bool` |
| `src/vibecheck/detect.py` | 89 | Manifest/text and extension-based language, framework, manifest detection. | `detect(root: str | Path) -> dict[str, list[str]]` |
| `src/vibecheck/masking.py` | 50 | Secret shortening and masking of quoted scanner messages. | `mask_secret(value: str) -> str`; `mask_quoted_secrets(text: str) -> str` |
| `src/vibecheck/merge.py` | 81 | Cross-tool deduplication for secret and swallowed-error families. | `dedupe_secrets(findings: Sequence[Finding]) -> list[Finding]` |
| `src/vibecheck/checks/__init__.py` | 72 | Built-in check registry/executor. | `run_checks(root: str | Path, *, offline: bool = False) -> tuple[list[Finding], list[tuple[str, str, str]]]` |
| `src/vibecheck/checks/base.py` | 124 | Check protocol, file iterator, AST helpers, finding factory. | `class Check(Protocol) { name: str; run(self, root: str | Path) -> list[Finding] }`; `@dataclass(frozen=True) class SourceFile`; `iter_files(root: str | Path, suffixes: Sequence[str]) -> Iterator[SourceFile]`; `parse_python(source: SourceFile) -> ast.Module | None`; `line_of(source: SourceFile, node: ast.AST) -> int | None`; `make_finding(*, check: str, rule: str, title: str, severity, file: str | None, line: int | None, explanation: str, impact: str, fix_prompt: str, confidence=None, snippet: str = "") -> Finding`; `fix_prompt_for(location: str, problem: str) -> str` |
| `src/vibecheck/checks/undeclared_imports.py` | 160 | Check 1: imported Python package is not declared. | `class UndeclaredImportsCheck { name; run(self, root: str | Path) -> list[Finding] }`; singleton `undeclared_imports_check` |
| `src/vibecheck/checks/nonexistent_packages.py` | 114 | Check 2: declared PyPI/npm package does not exist. | `default_lookup(name: str, ecosystem: str) -> bool | None`; `class NonexistentPackagesCheck { name; __init__(self, lookup: Lookup | None = None) -> None; run(self, root: str | Path) -> list[Finding] }`; singleton `nonexistent_packages_check` |
| `src/vibecheck/checks/placeholders.py` | 116 | Check 3: marker comments and stub Python functions. | `class PlaceholdersCheck { name; run(self, root: str | Path) -> list[Finding] }`; singleton `placeholders_check` |
| `src/vibecheck/checks/swallowed_errors.py` | 107 | Check 4: silent `except`/`catch` blocks. | `class SwallowedErrorsCheck { name; run(self, root: str | Path) -> list[Finding] }`; singleton `swallowed_errors_check` |
| `src/vibecheck/checks/hardcoded_secrets.py` | 82 | Check 5: credential-like literal assignments. | `class HardcodedSecretsCheck { name; run(self, root: str | Path) -> list[Finding] }`; singleton `hardcoded_secrets_check` |
| `src/vibecheck/checks/orphan_api_routes.py` | 120 | Check 6: frontend `/api/...` call with no recognized backend route. | `class OrphanApiRoutesCheck { name; run(self, root: str | Path) -> list[Finding] }`; singleton `orphan_api_routes_check` |
| `src/vibecheck/checks/env_files.py` | 141 | Checks 7 and 8: undocumented env variables and unignored `.env`. | `class EnvMissingFromExampleCheck { name; run(self, root: str | Path) -> list[Finding] }`; `class EnvNotIgnoredCheck { name; run(self, root: str | Path) -> list[Finding] }`; singletons `env_missing_from_example_check`, `env_not_ignored_check` |
| `src/vibecheck/checks/debug_and_cors.py` | 115 | Check 9: debug enabled and permissive CORS. | `class DebugAndCorsCheck { name; run(self, root: str | Path) -> list[Finding] }`; singleton `debug_and_cors_check` |
| `src/vibecheck/runners/__init__.py` | 31 | External runner exports. | Re-exports `Runner`, `Status`, `ToolResult`, all runner classes and singleton instances, and `run_tool` |
| `src/vibecheck/runners/base.py` | 152 | Runner protocol, subprocess helper, path normalization. | `Status = Literal["ran", "missing", "failed", "skipped"]`; `@dataclass class ToolResult`; `class Runner(Protocol) { name: str; run(self, root: str | Path) -> list[Finding] }`; `resolve_binary(binary: str) -> str | None`; `run_tool(command: Sequence[str], parse: Callable[[str], list[Finding]] | None = None, *, timeout: float = 60.0, cwd: str | Path | None = None) -> ToolResult`; `relative_path(filename: str | None, root: str | Path) -> str | None` |
| `src/vibecheck/runners/ruff.py` | 183 | Ruff JSON adapter. | `class RuffRunner { name; __init__(self, binary: str = "ruff", timeout: float = 60.0) -> None; run_with_status(self, root: str | Path) -> ToolResult; run(self, root: str | Path) -> list[Finding] }`; `ruff_runner` |
| `src/vibecheck/runners/bandit.py` | 118 | Bandit JSON adapter. | `class BanditRunner { name; __init__(self, binary: str = "bandit", timeout: float = 60.0) -> None; run_with_status(self, root: str | Path) -> ToolResult; run(self, root: str | Path) -> list[Finding] }`; `bandit_runner` |
| `src/vibecheck/runners/pip_audit.py` | 163 | pip-audit declared-requirements JSON adapter. | `class PipAuditRunner { name; __init__(self, binary: str = "pip-audit", requirements: str = REQUIREMENTS_FILE, timeout: float = 120.0) -> None; run_with_status(self, root: str | Path) -> ToolResult; run(self, root: str | Path) -> list[Finding] }`; `pip_audit_runner` |
| `src/vibecheck/runners/gitleaks.py` | 123 | Gitleaks directory JSON adapter with secret masking. | `class GitleaksRunner { name; __init__(self, binary: str = "gitleaks", timeout: float = 120.0) -> None; run_with_status(self, root: str | Path) -> ToolResult; run(self, root: str | Path) -> list[Finding] }`; `gitleaks_runner` |
| `src/vibecheck/runners/semgrep.py` | 169 | Bundled Semgrep rule JSON adapter. | `class SemgrepRunner { name; __init__(self, binary: str = "semgrep", config: str | Path = BUNDLED_CONFIG, timeout: float = 180.0) -> None; run_with_status(self, root: str | Path) -> ToolResult; run(self, root: str | Path) -> list[Finding] }`; `semgrep_runner` |
| `src/vibecheck/runners/eslint.py` | 195 | Bundled ESLint core-rule JSON adapter. | `class EslintRunner { name; __init__(self, binary: str = "eslint", config: str | Path = BUNDLED_CONFIG, timeout: float = 180.0) -> None; run_with_status(self, root: str | Path) -> ToolResult; run(self, root: str | Path) -> list[Finding] }`; `eslint_runner` |
| `src/vibecheck/runners/npm_audit.py` | 161 | `npm audit` lockfile JSON adapter. | `class NpmAuditRunner { name; __init__(self, binary: str = "npm", lockfile: str = LOCKFILE, timeout: float = 180.0) -> None; run_with_status(self, root: str | Path) -> ToolResult; run(self, root: str | Path) -> list[Finding] }`; `npm_audit_runner` |
| `src/vibecheck/report/__init__.py` | 6 | Report exports. | Re-exports `findings_as_json`, `render_html`, `render_report` |
| `src/vibecheck/report/html.py` | 326 | Self-contained HTML and JSON renderers. | `render_html(findings: Sequence[Finding], *, root: str | Path | None = None, detected: dict[str, list[str]] | None = None, checks: Sequence[tuple[str, str, str]] | None = None) -> str`; `findings_as_json(findings: Sequence[Finding]) -> str` |
| `src/vibecheck/report/text.py` | 151 | Rich terminal report renderer. | `render_report(findings: Sequence[Finding], *, console: Console | None = None, root: str | Path | None = None, detected: dict[str, list[str]] | None = None, checks: Sequence[tuple[str, str, str]] | None = None) -> None` |
| `src/vibecheck/rules/eslint.config.mjs` | 60 | Bundled ESLint flat config. | 22 enabled core rules across JS/JSX/TS/TSX (lines 35-58). |
| `src/vibecheck/rules/semgrep.yml` | 56 | Bundled Semgrep rules. | 7 rules: Python eval, exec, subprocess shell, TLS verification off, Django `mark_safe`; JavaScript `innerHTML`/`outerHTML`, child-process exec (lines 4-56). |

Public definition spans (line ranges on commit `7f68821`):

- `cli.py`: `_first_useful_line` 31-40; `_is_inside` 43-49; `main` 54-55; `doctor` 59-67; `scan` 92-153.
- `detect.py`: `detect` 46-89.
- `masking.py`: `mask_secret` 18-29; `mask_quoted_secrets` 35-50.
- `merge.py`: `dedupe_secrets` 61-81.
- `models.py`: `Severity` 9-16; `Confidence` 19-24; `Finding` 28-42.
- `checks/__init__.py`: `run_checks` 28-57.
- `checks/base.py`: `Check` 36-41; `SourceFile` 45-50; `iter_files` 53-70; `parse_python` 73-78; `line_of` 81-83; `make_finding` 86-116; `fix_prompt_for` 119-124.
- `checks/undeclared_imports.py`: `UndeclaredImportsCheck` 90-157; singleton 160.
- `checks/nonexistent_packages.py`: `default_lookup` 36-39; `NonexistentPackagesCheck` 71-111; singleton 114.
- `checks/placeholders.py`: `PlaceholdersCheck` 39-113; singleton 116.
- `checks/swallowed_errors.py`: `SwallowedErrorsCheck` 31-104; singleton 107.
- `checks/hardcoded_secrets.py`: `HardcodedSecretsCheck` 33-79; singleton 82.
- `checks/orphan_api_routes.py`: `OrphanApiRoutesCheck` 59-117; singleton 120.
- `checks/env_files.py`: `EnvMissingFromExampleCheck` 44-84; `EnvNotIgnoredCheck` 87-137; singletons 140-141.
- `checks/debug_and_cors.py`: `DebugAndCorsCheck` 19-112; singleton 115.
- `runners/base.py`: `Status` 20; `ToolResult` 24-35; `Runner` 39-44; `resolve_binary` 47-65; `run_tool` 68-141; `relative_path` 144-152.
- `runners/ruff.py`: `RuffRunner` 155-180; singleton 183.
- `runners/bandit.py`: `BanditRunner` 93-115; singleton 118.
- `runners/pip_audit.py`: `PipAuditRunner` 113-160; singleton 163.
- `runners/gitleaks.py`: `GitleaksRunner` 86-120; singleton 123.
- `runners/semgrep.py`: `SemgrepRunner` 129-166; singleton 169.
- `runners/eslint.py`: `EslintRunner` 152-192; singleton 195.
- `runners/npm_audit.py`: `NpmAuditRunner` 126-158; singleton 161.
- `report/html.py`: `render_html` 204-302; `findings_as_json` 305-326.
- `report/text.py`: `render_report` 63-151.

Total Python LOC under `src/vibecheck`: **3,353**.

### 1.2 Tests

| File | LOC | Tests | Coverage |
|---|---:|---:|---|
| `tests/test_checks.py` | 220 | 20 | Positive/negative examples for all nine checks plus `run_checks(offline=True)` against `samples/messy_app`. |
| `tests/test_detect.py` | 59 | 5 | Empty directory, Python manifests, JavaScript manifest, extension fallback, skipped vendored directory. |
| `tests/test_eslint.py` | 85 | 5 | Inline ESLint JSON parsing, severity/location mapping, empty output error, JS-free skip, missing binary. |
| `tests/test_gitleaks.py` | 93 | 7 | Masking, inline Gitleaks parsing/dedup, empty output error, missing binary, Bandit quoted-secret masking. |
| `tests/test_merge.py` | 87 | 6 | Cross-tool secret dedupe, line separation, non-secret preservation, same-tool preservation, swallowed-error collapse. |
| `tests/test_npm_audit.py` | 82 | 4 | Inline npm audit parsing, indirect vulnerability fallback, lockfile skip, empty output error. |
| `tests/test_pip_audit.py` | 85 | 6 | Object and list output parsing, clean result, requirements skip, missing binary, empty output error. |
| `tests/test_report_html.py` | 123 | 8 | HTML escaping, copy controls, severity buckets, check notes, empty report, glossary, JSON fields, path containment. |
| `tests/test_runners.py` | 65 | 5 | Live Ruff/Bandit sample runs, empty-directory runs, missing binary behavior. |
| `tests/test_semgrep.py` | 67 | 5 | Rule shortening, inline JSON parsing, duplicate collapse, missing config, missing binary. |
| **Total** | **966** | **71** | |

### 1.3 Sample Projects

| Sample | Files | What it exercises |
|---|---|---|
| `samples/insecure_app` | `app.py` (15 LOC) | Ruff syntax/lint diagnostics and Bandit B105/B608; bare `except`; dynamic SQL; hardcoded sample password. |
| `samples/leaky_app` | `api.js` (14), `config.py` (11), plus no package manifest | Gitleaks/hardcoded secrets, debug mode, open CORS, `child_process.exec`. |
| `samples/insecure_js` | `app.js` (29), `package.json` (7) | ESLint errors/warnings: `eval`, loose equality, empty `catch`, unused variable, duplicate key, unreachable code. |
| `samples/vulnerable_js` | `package.json` (9), `package-lock.json` (19) | `npm audit` mapping for an older `lodash` declaration. |
| `samples/messy_app` | `.env` (2), `.env.example` (2), `app.py` (36), `requirements.txt` (2), `static/app.js` (24) | All built-in checks at once, including a deliberately misspelled package in offline mode. |

The README says “Four deliberately broken samples” but then lists five (`README.md:115-122`).
All five exist.

---

## 2. End-to-End Data Flow

### 2.1 CLI Entry Point

`pyproject.toml:15-16` maps the `vibecheck` executable to `vibecheck.cli:main`.
`main()` is a Click group with global `--version` and `--help` (`cli.py:52-55`).

`scan()` executes in this order (`cli.py:92-153`):

1. **Input validation:** Click requires `PATH` to exist (`cli.py:71`), but does not require it to be a
   directory.
2. **No-op flag:** `no_ai` is assigned to `_` (`cli.py:96-98`).
3. **Detection seam:** `detected = detect(path)` returns:
   ```python
   dict[str, list[str]]  # keys: "languages", "frameworks", "package_files"
   ```
4. **External scan seam:** `findings` starts as `list[Finding]`; `checks` starts as
   `list[tuple[str, str, str]]`, where each tuple is `(check_name, status, reason)`.
   Runners are invoked in this fixed order (`cli.py:103-112`):
   `ruff`, `bandit`, `pip-audit`, `gitleaks`, `semgrep`, `eslint`, `npm-audit`.
   Each `runner.run_with_status(path)` returns a `ToolResult`:
   ```python
   @dataclass
   class ToolResult:
       status: Literal["ran", "missing", "failed", "skipped"]
       findings: list[Finding] = field(default_factory=list)
       stdout: str = ""
       stderr: str = ""
       returncode: int | None = None
   ```
   If `status != "ran"`, `_first_useful_line(result.stderr)` selects one line, truncated to 160
   characters, and stores it as the report reason (`cli.py:31-40,113-117`).
5. **Built-in check seam:** `run_checks(path, offline=offline)` returns
   `(list[Finding], list[tuple[str, str, str]])`; status strings are `ran`, `failed`, or
   `skipped`, and reasons are truncated to 160 characters (`checks/__init__.py:28-57`).
6. **Merge seam:** `dedupe_secrets(findings)` consumes and returns `list[Finding]`
   (`cli.py:123`).
7. **Terminal report seam:** `render_report(...)` writes Rich panels and tables to the console
   before any report-file write or containment refusal (`cli.py:125-131`).
8. **Path safety seam:** final HTML path is
   `(out_path or Path.cwd() / "vibecheck-report.html").resolve()`.
   `_is_inside(report_path, path)` uses `candidate.relative_to(folder.resolve())`. If inside,
   `scan` raises `click.ClickException` (`cli.py:133-138`).
9. **HTML seam:** `render_html(findings, root=path, detected=detected, checks=checks) -> str`,
   written as UTF-8 (`cli.py:140-143`).
10. **Optional JSON seam:** `findings_as_json(findings) -> str` is written to
    `report_path.with_name("findings.json")`, after the same containment check
    (`cli.py:146-153`). Parent directories are not created.

### 2.2 Type at Each Boundary

| Seam | Input | Output |
|---|---|---|
| Detection | `str | Path` | `dict[str, list[str]]` with `languages`, `frameworks`, `package_files` |
| External runner | `str | Path` | `ToolResult(status, list[Finding], stdout, stderr, returncode)` |
| Built-in check | `str | Path` | `list[Finding]`; registry wraps exceptions as `(name, "failed", reason)` |
| Merge | `Sequence[Finding]` | `list[Finding]` |
| Terminal report | findings, root, detected map, check status tuples | `None`; prints to Rich console |
| HTML report | findings, root, detected map, check status tuples | HTML `str` |
| JSON report | findings | JSON `str` |

---

## 3. Current Data Schema

There is no `ScannerStatus` type in the code. The runner status contract is
`vibecheck.runners.base.Status`, a `Literal` of four states (`runners/base.py:16-20`):

- `ran`: binary executed and output was parsed.
- `missing`: binary could not be resolved.
- `failed`: bad command, non-0/1 exit, timeout, OS error, missing bundled config, or parser error.
- `skipped`: project applicability check prevented execution.

Built-in checks use string statuses `ran`, `failed`, and `skipped`; they never emit `missing`
(`checks/__init__.py:43-56`).

### 3.1 Enums (`models.py:9-24`)

| Type | Values |
|---|---|
| `Severity(str, Enum)` | `CRITICAL="critical"`, `HIGH="high"`, `MEDIUM="medium"`, `LOW="low"`, `INFO="info"` |
| `Confidence(str, Enum)` | `HIGH="high"`, `MEDIUM="medium"`, `LOW="low"` |

### 3.2 `Finding` (`models.py:27-42`)

`Finding` is a non-frozen dataclass with no defaults and no validation:

| Field | Type |
|---|---|
| `id` | `str` |
| `tool` | `str` |
| `rule` | `str` |
| `title` | `str` |
| `severity` | `Severity` |
| `confidence` | `Confidence` |
| `file` | `str | None` |
| `line` | `int | None` |
| `snippet` | `str` |
| `plain_explanation` | `str` |
| `what_could_happen` | `str` |
| `fix_prompt` | `str` |

Scalar finding IDs are assembled inconsistently as `f"{tool}:{rule}:{file}:{line_or_0}"`, so
duplicate IDs are possible when multiple diagnostics share tool, rule, file, and line.

---

## 4. External Runner Architecture

### 4.1 Shared `run_tool` Behavior (`runners/base.py:47-152`)

1. `resolve_binary(command[0])` returns:
   - a path directly when the binary string contains a path separator and `Path.exists()` is true;
   - `shutil.which(binary)` first;
   - then `Path(sys.executable).absolute().parent / binary`.
2. Missing or empty command produces a `ToolResult`; no exception.
3. Invocation is argv-based, not `shell=True`:
   ```python
   subprocess.run(
       argv,
       capture_output=True,
       text=True,
       timeout=timeout,
       check=False,
       cwd=str(cwd) if cwd is not None else None,
   )
   ```
4. `capture_output=True` buffers all stdout/stderr without a byte limit.
5. `text=True` decodes with the process default encoding and strict error handling; a
   `UnicodeDecodeError` is not caught.
6. Exit codes `0` and `1` are both accepted because many scanners use `1` for “issues found”.
7. Any other exit code returns `failed` and retains raw `stdout` and `stderr`.
8. Parser exceptions are caught and returned as `failed`, with the exception text in `stderr`.
9. Empty output handling differs by parser: Ruff, Bandit, and Semgrep treat empty output as an
   empty result list (potentially falsely clean), while ESLint, Gitleaks, pip-audit, and npm treat
   empty output as failure.
10. `relative_path()` resolves both file and root and returns a POSIX relative path when possible;
    otherwise it returns the original path as POSIX.

### 4.2 Runner-by-Runner Contract

| Runner | Command and applicability | Timeout | Parsing and mapping | Missing/failure handling | Secret exposure notes |
|---|---|---:|---|---|---|
| Ruff (`runners/ruff.py:155-180`) | `ruff check --output-format json --no-cache <root>` | 60 s | Expects list; `location.row` -> line; rule-prefix severity mapping (`:85-103`); message masked with `mask_quoted_secrets` (`:123-125`). | Exit 0/1 accepted. Empty stdout becomes `[]`. Missing binary -> `missing`. | Scanner message/title/fix prompt are masked for quoted literals. File path is not masked. Raw stdout remains on `ToolResult`. |
| Bandit (`runners/bandit.py:93-115`) | Directory: `bandit -r -f json -q <root>`; file: omits `-r`. | 60 s | Expects dict with list `results`; maps Bandit severity/confidence (`:12-25`); masks `issue_text` (`:49-53`). | Exit 0/1 accepted. Empty stdout becomes `{}` -> no findings. | Quoted literals in messages are masked. Unquoted values, paths, raw stdout/stderr are not. |
| pip-audit (`runners/pip_audit.py:113-160`) | Requires `<root>/requirements.txt`; otherwise `skipped`. Command: `pip-audit -r <file> --disable-pip --no-deps --format json --progress-spinner off`. | 120 s | Accepts bare dependency list or `{"dependencies": [...]}`; dedupes `name:version:advisory`; descriptions truncated to 300 (`:24-28,31-110`). | Empty output -> `failed`; no requirements -> `skipped`; missing binary -> `missing`. | Advisory descriptions are external text and are not secret-masked. Raw `ToolResult` output remains. It may access the network regardless of `--offline`. |
| Gitleaks (`runners/gitleaks.py:86-120`) | `gitleaks dir <root> -f json -r - --no-banner --exit-code 0 --log-level error --redact=0` | 120 s | Expects list; dedupes by fingerprint or `File:Rule:StartLine`; `Secret` is passed through `mask_secret` (`:31-82`). | Empty output -> `failed`; missing binary -> `missing`. | `--redact=0` intentionally places the raw secret in captured stdout/`ToolResult`; parser masks its `snippet`, explanation, and derived fields. Description is not masked. Raw stdout stays in memory. |
| Semgrep (`runners/semgrep.py:129-166`) | Checks bundled config exists, then `semgrep scan --json --quiet --metrics=off --disable-version-check --config <bundled.yml> <root>` | 180 s | Expects dict `results`; dedupes `(rule,file,line)`; `ERROR` -> HIGH, `WARNING` -> MEDIUM, `INFO` -> LOW. | Missing config or binary -> `failed`/`missing`; empty stdout becomes `{}` -> no findings. | No masking. Bundled messages are static, but a caller can inject a custom config. |
| ESLint (`runners/eslint.py:152-192`) | Checks bundled config and `_has_javascript`; then `eslint --config <bundled.mjs> --format json --no-warn-ignored <root>` | 180 s | Expects list of file entries; maps selected rules to HIGH, ESLint severity 2 -> MEDIUM, warnings -> LOW. | No JS files -> `skipped`; empty output -> `failed`; missing config/binary -> `failed`/`missing`. | ESLint messages are not masked; parse errors may quote source text. |
| npm audit (`runners/npm_audit.py:126-158`) | Requires `<root>/package-lock.json`, then runs `npm audit --json` with `cwd=root`. | 180 s | Expects `vulnerabilities` dict; maps severity; extracts GHSA from advisory URL; fallback advisory when `via` has strings. | No lockfile -> `skipped`; empty output -> `failed`; missing binary -> `missing`. | Advisory text and URLs are not masked. It may access the network and npm cache regardless of `--offline`. |

### 4.3 Secret Leakage Through Process I/O

- Gitleaks raw secret output exists in `ToolResult.stdout` because `--redact=0` is required for
  fragment display (`runners/gitleaks.py:95-116`).
- `run_tool` prints nothing itself, so stdout is not directly written to disk. However, `ToolResult`
  objects retain raw scanner output in memory.
- For any runner whose status is not `ran`, the CLI places
  `_first_useful_line(result.stderr)` into the human HTML/text check table without masking
  (`cli.py:113-117`). A scanner that echoes a credential in an error message can leak it there.
- Parser failure diagnostics (`str(exc)`) are also not masked.
- Ruff, Bandit, hardcoded-secrets, and Gitleaks findings have targeted masking. Failed scanner
  reasons, raw snippets from other checks, paths, and all other scanner messages do not pass through
  a common final sanitizer.

### 4.4 Scanner Configuration and Version Coupling

- Ruff is not given `--isolated` or explicit rule selection; it can consume project or ancestor
  `ruff.toml`/`pyproject.toml` settings and exclusions.
- Gitleaks is not given `--no-config`; it can consume project or user configuration.
- Semgrep may consume `.semgrepignore`; ESLint uses its bundled config.
- Command flags and output schemas are version-coupled and untested against malformed output,
  timeouts, nonzero unusual exits, or real Semgrep/Gitleaks/ESLint/pip-audit/npm output.

---

## 5. The Nine Built-In Checks

All checks construct findings through `make_finding()` (`checks/base.py:86-116`), which sets
`tool="vibecheck"` and ID `check:<rule>:<file>:<line_or_0>`. File iteration is sorted and unbounded,
reads UTF-8 with replacement, and skips paths whose absolute parts contain configured directory
names (`checks/base.py:19-70`).

### 5.1 Undeclared Imports (`checks/undeclared_imports.py`)

- **Gate/manifests:** Runs only if one of `pyproject.toml`, `requirements.txt`, `setup.py`,
  `setup.cfg`, or `Pipfile` exists (`:18,95-98`).
- **Declaration parsing:** `_declared_packages()` (`:21-71`) reads requirements lines, strips inline
  `#` and version operators, lowercases and replaces `_` with `-`. For `pyproject.toml`, a
  line-oriented parser activates when a line begins with `dependencies` and contains `[`, then
  treats subsequent lines until one starts with `]`. Setup/Pipfile handling lowercases the whole
  file and contributes comma-split text without semantic parsing.
- **Import detection:** Python AST via `ast.Import` and absolute `ast.ImportFrom`; compares top-level
  module against `sys.stdlib_module_names`, local module stems/directories, and declared names
  (`:106-157`).
- **Severity/confidence:** HIGH / MEDIUM. Snippet empty; no masking.
- **False positives:** distribution/import name mismatches (`Pillow` vs `PIL`, `PyYAML` vs `yaml`),
  dev/optional dependency sections, extras/environment markers, false suppression when any nested
  `.py` file happens to share a package name.
- **False negatives:** JavaScript/TypeScript imports are ignored; single-line pyproject dependency
  arrays are missed; `setup.py`, `setup.cfg`, and `Pipfile` declarations are malformed; PEP 503 dot
  normalization is absent; relative imports are ignored.

### 5.2 Nonexistent Packages (`checks/nonexistent_packages.py`)

- **Gate:** Included unless `--offline`; `run_checks()` appends an explicit
  `("nonexistent-packages", "skipped", "offline mode")` status (`checks/__init__.py:54-55`).
- **Declarations:** Top-level `requirements.txt` entries and `package.json` `dependencies` plus
  `devDependencies` (`:42-68`). It does not parse `pyproject.toml`.
- **Lookup:** Sequential `urllib` request to `https://pypi.org/pypi/{name}/json` or
  `https://registry.npmjs.org/{name}` with a 6-second timeout (`:22-39`). HTTP 404 -> `False`;
  any other HTTP/network error -> `None`; only explicit `False` creates a finding (`:81-85`).
- **Severity/confidence:** CRITICAL / HIGH. Location is `requirements.txt` or `package.json`, line
  `None`; no masking.
- **False positives/negatives:** Package names are sent externally; transient lookups are suppressed
  (safe but incomplete); duplicates produce duplicate findings; pyproject-only dependencies are
  omitted. Sequential 6-second timeouts make worst-case runtime proportional to package count.

### 5.3 Placeholders (`checks/placeholders.py`)

- **Marker regex:** `\b(TODO|FIXME|XXX|HACK)\b|add your code here|your code here`,
  case-insensitive (`:18`), across `.py`, `.js`, `.jsx`, `.ts`, `.tsx`.
- **Stub parser:** Python AST `_is_stub()` (`:24-36`): removes expression statements whose value is
  any `ast.Constant`; an empty remainder or a single `ast.Pass` is a stub. A single
  `Raise(NotImplementedError())` call is also a stub. Dunder functions are skipped.
- **Severity/confidence:** Marker MEDIUM / HIGH with raw snippet up to 120 chars; empty function
  MEDIUM / MEDIUM.
- **False positives:** Marker words in prose, documentation, comments, or strings; bare `pass` in
  legitimate abstract methods or protocol adapters.
- **False negatives:** JavaScript/TypeScript stub bodies are not analyzed; a marker and empty
  function can produce two findings; `raise NotImplementedError` without a call is missed; the
  compiled `_STUB_FUNCTION` regex at lines 19-21 is unused despite advertising return-placeholder
  patterns.

### 5.4 Swallowed Errors (`checks/swallowed_errors.py`)

- **Python AST:** Fires when `ExceptHandler` body has no statements after removing `Pass`, or has
  one `ast.Expr(ast.Constant(...))` expression (`:21-28,39-73`).
- **JavaScript regex:** `catch\s*(\([^)]*\))?\s*\{\s*\}` applied line-by-line (`:18,75-103`).
- **Severity/confidence:** MEDIUM / HIGH; JS finding includes raw line up to 120 chars; Python
  snippet empty.
- **False positives:** Python handler containing only a literal string is flagged; comments do not
  exist in the AST.
- **False negatives:** Multi-line empty JS `catch` blocks are missed; comments inside a catch block
  make it non-empty; only same-line formatting is detected. Local variable `caught` at line 49 is
  computed and unused.

### 5.5 Hardcoded Secrets (`checks/hardcoded_secrets.py`)

- **Regex (`:14-18`):**
  ```regex
  (?P<name>[A-Za-z0-9_]*(?:password|passwd|secret|token|api[_-]?key|apikey|access[_-]?key)[A-Za-z0-9_]*)\s*[:=]\s*["'](?P<value>[^"'\n]{8,})["']
  ```
  case-insensitive, over Python/JS/TS suffixes.
- **Suppression:** Full-line `#`/`//` comments; exact placeholder values and `your_`, `your-`, `<`
  prefixes; any line containing `os.environ` or `process.env` (`:43-51`).
- **Masking:** `mask_secret(value)` is used for `snippet` and explanation (`:53,63-66`).
- **Severity/confidence:** CRITICAL / HIGH.
- **False positives:** Documentation strings, inline comments, tests/fixtures, generic object fields
  named `token`, identifier matches not actually used as credentials.
- **False negatives:** `.env`, JSON, YAML, TOML, and config files are not scanned; quoted fallbacks
  on lines containing `os.environ` are skipped; multiline/concatenated secrets and unquoted values
  are missed; multiple secrets on one line generate colliding IDs.

### 5.6 Orphan API Routes (`checks/orphan_api_routes.py`)

- **Backend discovery:** Any Python function decorator whose call has a string constant beginning
  `/` is accepted, regardless of decorator name (`:29-46`). Express discovery uses
  `app.(get|post|put|patch|delete|all|use)("...")` (`:48-54`).
- **Frontend discovery:** Regex matches single-line `fetch(...)`, `axios.get|post|put|patch|delete`,
  or `$.get|post|ajax`, followed by a quoted/template argument (`:12-16`). Only paths with at least
  `/segment/...` form are checked (`:18`).
- **Normalization:** Removes query/fragment, replaces `${...}` and `{...}` with `:param`, removes
  trailing slash (`:21-26`). Matching is method-agnostic. A broad prefix test suppresses any path
  sharing the pre-parameter prefix of any parameterized backend route (`:84`).
- **Severity/confidence:** HIGH / MEDIUM; raw call path up to 120 chars is stored in `snippet`.
- **False positives:** Dynamic/unrecognized backend registration suppresses or misses routes;
  however arbitrary Python decorators accepting `/...` are over-recognized.
- **False negatives:** `axios(config)`, `XMLHttpRequest`, variables, multiline calls, router prefixes,
  Next.js filesystem routes, Next/FastAPI routers named other than `app`, HTTP-method mismatches,
  and dynamic URLs are missed. Prefix matching at line 84 can suppress unrelated routes.
- **Secret risk:** Query strings are removed for matching, but `snippet=raw[:120]` retains them, so
  tokens in request URLs can appear unmasked in HTML, text, and JSON reports.

### 5.7 Env Missing From Example (`checks/env_files.py:44-84`)

- **Gate:** Requires a top-level `.env.example`, `.env.sample`, or `.env.template`.
- **Usage regexes:** Python `os.environ[...]`, `os.environ.get(...)`, `os.getenv(...)`; JavaScript
  `process.env.NAME` or `process.env["NAME"]` (`:12-14`). First occurrence per name is retained.
- **Documented names:** Parses `KEY=...` lines from the three example filenames (`:30-41`).
- **Severity/confidence:** MEDIUM / HIGH; no snippet/masking.
- **False positives/negatives:** Comments and strings can match regexes; imported `environ` aliases
  and destructuring are missed; case is exact; only root-level example files are read.

### 5.8 Env Not Ignored (`checks/env_files.py:87-137`)

- **Gate:** Requires top-level `.env`.
- **Ignore logic:** Reads only root `.gitignore`; it recognizes exactly `.env`, `/.env`, `*.env`,
  `.env*`, and `*/.env` (`:107-110`).
- **Severity/confidence:** CRITICAL / HIGH; reports location `.gitignore`, line `None`, even when
  `.gitignore` does not exist.
- **False positives:** Negation patterns, nested `.gitignore`, global excludes, and already-tracked
  state are ignored; a negated `.env` line after `.env` is not detected.
- **False negatives:** Equivalent glob forms outside the hard-coded set, leading whitespace/slash
  nuances, case changes, and actual `git check-ignore` semantics are not represented.

### 5.9 Debug and CORS (`checks/debug_and_cors.py:19-112`)

- **Python debug AST:** Fires for direct assignment to a `Name` whose `.upper()` is `DEBUG` with a
  constant `True`, and for any call with keyword `debug=True` (`:31-55`).
- **JS debug regex:** `\bdebug\s*:\s*true\b`, case-insensitive (`:16,57-89`).
- **CORS regex:** `cors\s*\(\s*\)|cors\s*\(\s*\{\s*(?:origin\s*:\s*["'*]["']|origin\s*:\s*true)`
  on JavaScript lines (`:12-15`).
- **Severity/confidence:** MEDIUM / HIGH; JS findings include raw line up to 120 chars.
- **False positives:** Any call with `debug=True`, comments, strings, or similarly named functions;
  arbitrary `debug: true` object key.
- **False negatives:** Annotated/attribute assignment to debug, Python CORS configuration, list
  origins, callback origins, multiline JS calls, case variants of `DEBUG`, and non-JS CORS.
- The bundled Semgrep file has no `python.debug-true` or `javascript.cors-open` rule, despite
  impact-map entries for both (`runners/semgrep.py:46-61`).

---

## 6. Merge and Deduplication

Implementation: `src/vibecheck/merge.py:16-81`.

### 6.1 Exact Algorithm

1. `_family()` classifies a finding as:
   - `"secret"` when `finding.tool == "gitleaks"` or `finding.rule` is in
     `{B105, B106, B107, S105, S106, S107, hardcoded-secret, generic-api-key,
     aws-access-token, aws-secret-key, stripe-access-token, private-key}`.
   - `"swallowed-error"` when rule is `{B110, no-empty, swallowed-error}`.
   - `None` otherwise.
2. Findings with no family, no file, or no line are kept unchanged in the ungrouped output.
3. Group key is exactly `(finding.file, finding.line, family)`.
4. Winner is `max(group, key=_score)` where `_score` is
   `(severity_rank, tool_rank)`:
   - severity rank: INFO 1, LOW 2, MEDIUM 3, HIGH 4, CRITICAL 5; unknown 0;
   - tool rank: `gitleaks=3`, `vibecheck=2`, every other tool `1`.
5. Every finding in the group whose `.tool == winner.tool` is retained; all other tools are dropped.
6. Ungrouped findings are emitted first in original order; group results follow by dictionary
   insertion order. This can reorder findings relative to input.

### 6.2 Failure Modes

- Line/file-only matching misses a multiline secret or an overlapping diagnostic whose line number
  differs.
- Path spelling differences prevent matching because there is no canonicalization inside merge.
- The scoring chooses severity before checking the rule/tool authority, so an unrelated higher
  severity tool wins.
- Keeping every finding from the winner's tool preserves all same-tool findings, while dropping all
  other-tool findings even if they identify independent issues on the same line.
- It fixes duplicate IDs only incidentally; ungrouped duplicate IDs remain.
- Grouping includes all `.env` or other findings only if their hard-coded rule matches; other
  scanner duplicates (Ruff/ESLint/Semgrep overlap, duplicate package lookups) remain.
- The public function is named `dedupe_secrets`, although it also handles swallowed errors.

---

## 7. Masking and Redaction

Implementation: `src/vibecheck/masking.py:11-50`.

### 7.1 Exact Behavior

- `mask_secret(value)`:
  - strips surrounding whitespace;
  - returns `""` for empty input;
  - for length `< 16`, returns `*` repeated by the original length;
  - for length `>= 16`, returns first 4 characters, `*` repeated `len - 8`, and last 4 characters.
- It preserves exact length, which reveals secret-length information. Exactly 16 characters reveals
  8 of 16 characters.
- `mask_quoted_secrets(text)` matches ASCII single- or double-quoted literals of at least four
  non-newline, non-matching-quote characters and calls `mask_secret` on each.
  It does not handle backticks, unquoted values, escaped quotes reliably, or multiline literals.
  It masks every matching quoted literal, not only credential-like messages.

### 7.2 Covered Paths

- Hardcoded-secrets check: masked `snippet` and masked value embedded in `plain_explanation`
  (`checks/hardcoded_secrets.py:53-66`).
- Gitleaks: `snippet`, explanation, and all values derived from the masked fragment
  (`runners/gitleaks.py:48-77`).
- Ruff and Bandit messages before assigning `title`, `plain_explanation`, and `fix_prompt`
  (`runners/ruff.py:123-149`; `runners/bandit.py:49-88`).

### 7.3 Gaps

- No final masking pass spans every `Finding` field.
- `_first_useful_line(stderr)` used in the CLI check table is unmasked.
- Scanner stderr and raw captured stdout are retained unmodified on `ToolResult`.
- Generic check snippets may expose source lines: placeholders, swallowed JS errors, route paths,
  and debug/CORS findings.
- File paths and finding titles assembled from package names are not masked.
- ESLint and Semgrep messages are not masked.
- HTML and JSON escaping protects markup/JSON syntax but does not redact content.
- Gitleaks scans with `--redact=0`; raw output exists in process memory before the parser strips it
  from the `Finding`.

---

## 8. HTML Report Renderer

Implementation: `src/vibecheck/report/html.py`.

### 8.1 Construction and Escaping

- Manual HTML composition by f-strings and a list joined with `\n` (`:172-302`). No template engine.
- Dynamic values are wrapped in `html.escape()`: title, location, snippet, explanations, impact,
  fix prompt, checked names, statuses, reasons, root, languages, timestamp, bucket labels, and
  glossary text.
- Numeric indices and internally controlled bucket classes/IDs are interpolated directly.
- Inline event handler uses only an internally generated `fix-{number}` ID:
  `onclick="copyFix('fix-1', this)"` (`:195-199`).
- All inspected dynamic HTML paths are escaped. The static `_STYLE` and `_SCRIPT` blocks are
  trusted constants.
- `<title>` escapes root text. Root with quote characters is safe because escaping occurs inside
  normal text context rather than an attribute.
- JSON output uses `json.dumps(..., indent=2)` with default `ensure_ascii=True`
  (`:305-326`).

### 8.2 Inline CSS, JavaScript, and XSS Posture

- CSS is embedded at lines 72-122; script is embedded at lines 124-150. There are no external
  requests or assets.
- There is no Content Security Policy, nonce, or integrity metadata; the report has no network
  dependency, but a local file can still invoke the clipboard API.
- Current HTML rendering has a sound escaping posture for attacker-controlled finding fields and
  for `root`. `html.escape()` escapes `&`, `<`, `>`, `"`, and `'` by default.
- The implementation accepts pre-masked strings from callers; it does not independently verify
  that secrets were redacted.
- The inline script silently catches `document.execCommand("copy")` failure and gives no error
  state to the user.

### 8.3 Report Content and Accessibility

- Semantic document structure: `lang="en"`, viewport meta, headings, table cells, `<button
  type="button">`, and a footer disclaimer.
- Missing or weak areas:
  - no table caption or `scope` attributes on column headers;
  - no association between copy button and hidden prompt;
  - no live-region announcement for “Copied”;
  - no explicit focus-visible style;
  - summary tiles are visual `div`s without semantic list/region markup;
  - `finding.tool`, `finding.rule`, `finding.id`, and `finding.confidence` are omitted from HTML;
  - detected frameworks and package files are accepted but not rendered;
  - multiple `style=` inline attributes remain in empty/check states.
- The terminal renderer (`report/text.py`) does not escape Rich markup in finding strings. Content
  from scanned projects containing `[...]` sequences can alter terminal rendering or interpret
  link/control-like tags.

---

## 9. Dead Code, Stubs, Duplication, and Edge Cases

### 9.1 Dead Code, Stubs, and No-Ops

- `--no-ai` is a documented no-op (`cli.py:72,93-98`; `README.md:110`).
- `checks.placeholders._STUB_FUNCTION` is compiled but never used (`placeholders.py:19-21`).
- `checks.swallowed_errors.py:49` computes `caught` but never uses it.
- `checks.base.line_of()` is exported locally but unused by all checks (`base.py:81-83`).
- `checks.undeclared_imports._declared_packages()` has a loop over `("install_requires",
  "dependencies", "packages")` that only breaks or falls through and does not parse those files
  correctly (`undeclared_imports.py:57-69`).
- `runners/semgrep.py` documents and maps `python.debug-true` and `javascript.cors-open`, but those
  rules are absent from `rules/semgrep.yml`.
- `detected["frameworks"]` and `detected["package_files"]` are produced but unused in HTML.
- The README claims `--offline` skips the network check; it skips only the existence lookup, while
  pip-audit and npm audit can still use the network.
- The README says four samples but lists and includes five.

### 9.2 Duplicated Logic

- Three variants of skip-directory sets exist:
  `detect.SKIP_DIRS` (`detect.py:9`), `checks.base.SKIP_DIRS` (`checks/base.py:19-32`), and
  `runners.eslint._SKIP_DIRS` (`eslint.py:18`).
- Every runner repeats the same `run()` wrapper returning only `run_with_status(...).findings`.
- `_trim()` is duplicated in `gitleaks.py:15-19` and `pip_audit.py:24-28`.
- Secret detection overlaps across Bandit, Ruff, Gitleaks, Semgrep/custom rules, and the built-in
  secret check; CORS/debug checks overlap conceptually with Semgrep but the rules are not present.
- JSON output repeats the `Finding` schema manually (`report/html.py:309-322`), so model changes can
  drift from export format.

### 9.3 Filesystem and Runtime Edge Cases

- `iter_files()` and `root.rglob("*")` walk unbounded directory trees; `sorted(...)` materializes
  every path first (`checks/base.py:53-70`).
- No file-size cap: candidate source files are read completely into memory. Binary files with a
  source suffix are read with UTF-8 replacement characters.
- No `.gitignore` honoring in built-in checks; vendored/generated/test files can be scanned.
- Directory skipping checks all `Path.parts`, including absolute ancestors. If the scanned root is
  under a directory named `build`, `venv`, `dist`, etc., every file can be skipped.
- Symlinked files pass `is_file()` and can cause files outside the root to be read; this can leak
  external data into findings while presenting it under the link's relative path.
- Permission errors during traversal are not handled; only file reads in `iter_files()` catch
  `OSError`.
- Non-UTF-8 source is handled with replacement in built-in checks/detection, but `run_tool` uses
  strict platform decoding and can raise `UnicodeDecodeError`.
- Deep directories can hit recursion/path length limits. `Path.rglob` behavior for directory
  symlinks changes across Python versions.
- Top-level manifest/gitignore reads in individual checks do not consistently catch `OSError`; a
  failure aborts that whole check through `run_checks()`.
- `scan` accepts a file path, but detection and most built-in checks assume a directory and silently
  produce no findings; Bandit has a special file mode while other external tools still receive a
  file path.
- Report parent directories are not created. Writing to a missing parent, directory, or unwritable
  location raises an uncaught `OSError`.
- Default output is in CWD. If CWD is the scanned root (e.g. `vibecheck scan .`), writing is
  refused and the user must provide an external `--out`.

### 9.4 Unbounded Work

- No global scan deadline; runner timeouts are independent and can total roughly 13 minutes before
  package-existence requests (`60 + 60 + 120 + 120 + 180 + 180 + 180 = 900s`).
- `nonexistent-packages` performs one sequential request per declared package with 6-second timeout.
- Subprocess stdout/stderr capture and Gitleaks output have no size limit.
- `sorted(root.rglob("*"))` and whole-file reads are unbounded in count and size.

---

## 10. Existing Test Suite

### 10.1 Style and Patterns

- Plain pytest functions, no classes or custom fixtures.
- Temporary projects are built with pytest’s `tmp_path`, using a small local `write()` helper in
  `tests/test_checks.py:20-24`.
- Sample-based tests point at `samples/messy_app`, `samples/insecure_app`, etc. via `Path`.
- Parser tests pass inline `json.dumps(...)` fixtures directly to private functions such as
  `_parse_eslint_output`, `_parse_gitleaks_output`, `_parse_semgrep_output`,
  `_parse_pip_audit_output`, and `_parse_npm_audit_output`.
- `tests/test_report_html.py` and `tests/test_merge.py` define local finding factories.
- Only Ruff and Bandit have live sample integration tests (`tests/test_runners.py:16-47`). Missing
  binaries are tested with deliberately nonexistent names.
- Tests do not invoke the CLI in a subprocess or via `click.testing.CliRunner`.

### 10.2 Coverage Gaps

- No end-to-end CLI tests for `scan`, flags, exit codes, report writes, refusal paths, JSON output,
  or console output.
- No tests for malformed JSON, wrong top-level JSON types, timeouts, unexpected exit codes, parser
  exceptions, or non-UTF-8 scanner output.
- No tests for real pip-audit, npm audit, Semgrep, Gitleaks, or ESLint execution; only parsers and
  missing-binary/config/structure paths are tested.
- No tests for scanner configuration leakage (`ruff.toml`, `.gitleaks.toml`, `.semgrepignore`) or
  offline behavior of pip-audit/npm audit.
- No tests for symlinks, huge files, binary files, non-UTF-8 source, deep trees, permission errors,
  ignored vendored directories, or no-parent report directories.
- No tests for merges with path normalization differences, multiline findings, duplicate IDs, or
  result ordering.
- No tests that every leak channel is redacted (stderr reasons, generic snippets, paths, ESLint and
  Semgrep messages).
- No accessibility assertions or browser/DOM tests for the HTML/JS.
- No tests for framework/package-file display in HTML.
- The two live scanner tests are not skipped/decorrelated when binaries are absent, so the suite is
  environment-dependent.

---

## 11. Brittle Areas, Ordered by Risk

1. **`--offline` does not stop network access.** It skips only `nonexistent-packages`, while
   `pip-audit` and `npm audit` run whenever their input files exist (`cli.py:113-121`;
   `runners/pip_audit.py:128-157`; `runners/npm_audit.py:141-155`). This contradicts the stated
   privacy/offline contract.
2. **Secret redaction is not a final output invariant.** Raw scanner stderr, generic line snippets,
   request-query snippets, file paths, and ESLint/Semgrep messages bypass masking. Gitleaks also
   keeps raw stdout in `ToolResult` due to `--redact=0`.
3. **Scanner absence is reported honestly but tests are not hermetic.** Two of 71 tests fail when
   Ruff or Bandit is absent; CI results depend on globally installed scanner versions and flags.
4. **Unbounded filesystem and subprocess work.** Full `rglob` materialization, full-file reads,
   full subprocess capture, sequential 6-second HTTP lookups, and no output/input size caps expose
   memory and latency risk.
5. **Directory boundary and symlink safety are incomplete.** File symlinks can read outside the
   scan root; absolute ancestor names can suppress all files via `SKIP_DIRS`; `.gitignore` is not
   honored by built-in checks.
6. **Built-in parsers are deliberately superficial and have clear false positives/negatives.**
   Undeclared-import manifest parsing, route matching, env parsing, debug/CORS detection, and
   placeholder stubs will be fragile when v2 adds languages, manifests, monorepos, and frameworks.
7. **Deduplication is lossy and line-based.** It can drop distinct issues from non-winning tools,
   misses multiline/path-normalized matches, and reorders findings.
8. **Scanner output/config contracts are implicit.** Ruff/Gitleaks can read local configuration;
   ESLint has no TypeScript parser dependency; semgrep rules omit advertised debug/CORS rules.
9. **Report destination handling is brittle.** Parent directories are not created, default output
   fails when scanning CWD, paths are checked after console output, and JSON has a separate late
   write.
10. **HTML omits analysis metadata.** Tool, rule, confidence, frameworks, and package files are not
    rendered, while JSON includes only the model fields. The HTML and JSON surfaces can diverge.
11. **Terminal output permits Rich markup injection from untrusted finding text.** The HTML path
    escapes content, but `report/text.py` interpolates title, explanations, file paths, and status
    reasons directly.
12. **Detection is shallow and internal paths are inconsistent.** Framework detection is simple
    word matching over manifests; HTML only displays languages; internal skip lists differ.
13. **Status semantics can mislead.** Ruff/Bandit/Semgrep treat empty output as a clean result;
    every `run()` convenience method discards failure/skip state and returns `[]`, making incomplete
    analysis look clean to API callers.
14. **File-input behavior is undefined.** Click allows a file `PATH`, but most scanners/checks
    assume a directory and silently return nothing.
15. **README and code have drifted.** Offline claims, sample count, Semgrep rule coverage, and
    scanner pass prerequisites do not match the implementation.

---

## 12. Exact CLI Surface

Executable entry point: `vibecheck = vibecheck.cli:main` (`pyproject.toml:15-16`).  
Running the module directly is also supported through `if __name__ == "__main__": main()`
(`cli.py:156-157`).

### 12.1 Commands and Options

- `vibecheck [--version] [--help]`
  - `--version` prints `vibecheck, version 0.1.0`.
  - `--help` shows the Click group help.
- `vibecheck doctor`
  - No options.
  - Reports PATH availability for `ruff`, `bandit`, `pip-audit`, `semgrep`, `gitleaks`, `eslint`,
    `npm` (`cli.py:26,58-67`).
- `vibecheck scan [OPTIONS] PATH`
  - `PATH`: required existing path (`click.Path(exists=True, path_type=Path)`); not restricted to
    directories.
  - `--no-ai`: boolean flag; accepted and ignored.
  - `--json`: boolean flag; additionally writes `findings.json`.
  - `--offline`: boolean flag; skips only the built-in package-existence check.
  - `--out PATH`: optional human report path; defaults to
    `Path.cwd() / "vibecheck-report.html"`.
  - `--help`.

### 12.2 Files Written

- HTML: `<resolved out_path>` or `<resolved CWD>/vibecheck-report.html`.
- JSON when `--json`: `report_path.with_name("findings.json")`, regardless of `out_path` filename.
- No JSON schema version, scan metadata, timestamp, or check-status array is written to JSON.
- Existing files are overwritten silently.
- Files inside the scanned root are refused through `click.ClickException`.
- Parent directories are not created.

### 12.3 Exit Codes

| Condition | Exit code |
|---|---:|
| Successful `doctor`, help, or version | 0 |
| Successful `scan`, regardless of number/severity of findings | 0 |
| `scan` completes even when scanners are `missing`, `failed`, or `skipped` | 0 |
| Report path resolves inside scanned folder (Click exception) | 1 |
| Missing `PATH` or invalid/unknown CLI arguments | 2 (Click usage error) |
| Uncaught I/O or runtime exception (e.g. report parent missing, decode error) | Python/Click failure, normally 1 |
| `--no-ai` | No behavioral change |

There is no CI-oriented “findings found” exit code and no severity threshold.
