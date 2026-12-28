# VibeCheck

VibeCheck is a command-line tool for people who build apps by asking AI for the code and cannot
read it well: it scans a project folder and writes one report that says what is broken, why it
matters, and what to paste back into your AI to fix it.

![A VibeCheck report on a deliberately broken sample project](docs/report.png)

It runs scanners that already exist, plus nine checks of its own for the mistakes AI-written code
tends to make, and explains each finding in plain words. It never runs, imports, builds or installs
the project it looks at, and it never changes a file in it.

## Install

You need Python 3.11 or newer. On Windows, tick **Add Python to PATH** during the Python installer.

```bash
git clone https://github.com/xerxes0001/vibecheck.git
cd vibecheck
python -m venv .venv
```

Activate the environment. In PowerShell:

```powershell
.venv\Scripts\activate
```

If PowerShell refuses to run the activate script, run
`Set-ExecutionPolicy -Scope Process RemoteSigned` once, then try again. In macOS or Linux:

```bash
source .venv/bin/activate
```

Install VibeCheck and its test tools:

```bash
pip install -e ".[dev]"
```

The scanners are separate programs, so install the ones you want. VibeCheck works with whichever
are there and says plainly which ones were missing:

```bash
pip install ruff bandit pip-audit semgrep
```

- **gitleaks**: download the build for your system from the
  [gitleaks releases page](https://github.com/gitleaks/gitleaks/releases) and put the binary
  somewhere on your `PATH` (`brew install gitleaks` on macOS).
- **ESLint and npm audit**: install [Node.js LTS](https://nodejs.org). ESLint itself comes from
  `npm install -g eslint`.

Check what is available:

```bash
vibecheck doctor
```

## Use it

```bash
vibecheck scan path/to/your/project
```

That prints a summary in the terminal and writes `vibecheck-report.html` in the folder you ran the
command from. Open it by double-clicking: the report is one self-contained file with no network
calls. Each finding has a **Copy fix prompt** button that puts an instruction on your clipboard to
paste into your AI.

```bash
vibecheck scan myapp --out ~/Desktop/report.html    # write the report somewhere else
vibecheck scan myapp --json                         # also write findings.json
vibecheck scan myapp --offline                      # skip the one check that needs the network
vibecheck scan myapp --no-ai                        # keep the built-in explanations
vibecheck scan myapp --ai-model llama3.2            # which Ollama model rewrites explanations
vibecheck scan myapp --ollama-url http://127.0.0.1:11434
```

The report is never written inside the folder being scanned, and the scan never writes to the
project at all.

### Optional plain-language explanations

Every finding already carries a written explanation, so the tool works with no AI at all. If
[Ollama](https://ollama.com) is running on the same machine, VibeCheck asks the local model to
rewrite each explanation more simply:

```bash
ollama pull llama3.2
vibecheck scan myapp
```

The model may only rewrite words. It cannot add a finding, remove one, change a severity, or change
the order: those come from the scanners and checks alone, and the report says which findings were
rewritten and by which model. If no local model is running the scan carries on with the built-in
explanations, and the checks table says so instead of pretending the AI ran.

## What it checks

Seven external scanners do the work, each driven through one shared subprocess helper in
`runners/base.py`:

Python:

- Ruff covers errors and code quality.
- Bandit covers security problems.
- pip-audit reports known vulnerabilities in the packages a `requirements.txt` declares. It runs
  with `--disable-pip`, so it never builds an environment or installs the project's dependencies;
  it only compares the declared versions against the advisory database.

JavaScript and TypeScript:

- ESLint runs the configuration bundled in `src/vibecheck/rules/eslint.config.mjs`. Only core
  rules are used, so a scan needs no plugins, no install step and no network.
- npm audit reports known vulnerabilities in a project's npm packages. It runs only when a
  `package-lock.json` already exists, because it must not install anything to create one.

Both:

- Gitleaks finds hardcoded secrets.
- Semgrep runs the rules bundled in `src/vibecheck/rules/semgrep.yml`, so a scan never contacts the
  Semgrep registry. The rules cover the mistakes AI-written code tends to make: `eval`, `exec`,
  shell commands built from strings, TLS checking turned off, Django `mark_safe`, debug mode left
  on, `innerHTML`, and CORS open to every origin.

### Nine checks of our own

Scanners do not look for the mistakes that are specific to code written by asking an AI for it, so
`src/vibecheck/checks/` has nine rules of our own. Each one has a test that should trigger it and a
test that should not.

1. **undeclared-imports** finds a package the code imports but the project never declares.
2. **nonexistent-packages** finds a declared package that does not exist on PyPI or npm, which is
   usually a name an AI invented. Only the package names are sent, never any code, and `--offline`
   skips this check entirely.
3. **placeholders** finds `TODO` markers and functions whose whole body is `pass` or
   `NotImplementedError`.
4. **swallowed-errors** finds an `except` or `catch` block that catches an error and does nothing.
5. **hardcoded-secrets** finds a password, key or token written into the code as a literal.
6. **orphan-api-routes** finds a frontend call to an API route the backend never defines. It says
   "Possible" because the route may be defined somewhere the check cannot see.
7. **env-missing-from-example** finds an environment variable the code reads but `.env.example`
   does not list.
8. **env-not-ignored** finds a real `.env` file that `.gitignore` does not exclude.
9. **debug-and-cors** finds a debug switch left on, or CORS open to every origin.

When several tools report the same problem at the same line, `merge.py` keeps the most useful one,
so one problem gets one card.

### Secrets are never printed in full

Gitleaks reports where a secret is and which rule matched. The value itself is shown as a short
recognisable fragment, such as `AKIA************B3VC`, and the raw value is never written to the
report. Bandit quotes the offending value back in its own messages, so those messages are masked
the same way before they reach the report, and before any text is sent to a local model.

If a runner's binary is not installed it reports status `missing` instead of raising. If a check
does not apply to the project, or cannot run safely, the report says so and names the check instead
of claiming a clean result.

## What it cannot tell you

- **It cannot prove the project is safe.** It only reports what these scanners and checks can see.
- **It cannot tell you whether the app does what you wanted.** A program can be tidy, quiet and
  completely wrong.
- **It does not run anything.** Bugs that only appear when the app is running, such as a logic
  error that shows the wrong total, are outside what a static scan can find.
- **It looks at the code you have now**, not at what is already in your git history. A key that was
  committed and then deleted is still in the history, and this scan will not see it.
- **A quiet report is not a clean bill of health.** If a scanner is not installed, or a check was
  skipped, the report says which ones did not run, because a check that did not run found nothing
  for the wrong reason.

## Privacy: what leaves the computer

- No telemetry, no accounts, no analytics. VibeCheck itself sends nothing anywhere.
- The report is written on your computer and stays there.
- **Package names only**: the nonexistent-package check asks PyPI and npm whether a name exists.
  It sends the name and nothing else, never code. `--offline` skips it.
- **Vulnerability lookups**: pip-audit and npm audit query their advisory databases with the
  package names and versions from your manifest files, the same way they do when you run them
  yourself.
- **The local model is local**: if Ollama is running, the only text sent to it is a finding's own
  title, explanation and impact, with secrets masked. The scanned code, the file contents and the
  file paths are never sent, and nothing goes to a hosted AI service.
- Nothing else in a scan touches the network.

## How it did on the samples

Five deliberately broken sample projects and one clean one are in `samples/`, and the test suite
uses all of them. These are the real counts from a scan on 28 December 2026, with all seven
scanners installed:

| Sample | What is planted in it | Findings |
| --- | --- | --- |
| `samples/insecure_app` | a fake password, a SQL query built from user input, a bare `except` | 4 |
| `samples/leaky_app` | a fake AWS key, an open CORS policy, debug mode on | 7 |
| `samples/insecure_js` | `eval`, `==`, an empty `catch`, a duplicate key, dead code | 8 |
| `samples/vulnerable_js` | an out-of-date npm package with known advisories | 5 |
| `samples/messy_app` | all nine of our own checks, at once | 15 |
| `samples/clean_app` | nothing: it is there to catch false alarms | 0 |

All six faults the build guide asks to plant are caught: the fake API key, the SQL query built by
joining user input, the undeclared import, the empty error handler, the button calling an API route
that does not exist, and the leftover `TODO`. The clean sample produces no findings at all.

The counts that come from vulnerability databases move as advisories are published, so
`vulnerable_js` and the pip-audit findings can change without the code changing. Everything else in
that table is stable.

## How to add a new check

A check is a class with a `name` and a `run(root)` that returns a list of `Finding`s. Nothing is
imported or executed: you read files and report what you see.

**1. Create `src/vibecheck/checks/my_check.py`.** This one fires on every Python file, which is all
a new check needs to start from:

```python
"""Check 10: something the scanners do not look for."""

from __future__ import annotations

from pathlib import Path

from vibecheck.checks.base import fix_prompt_for, iter_files, make_finding
from vibecheck.models import Confidence, Finding, Severity


class MyCheck:
    """One sentence on what this catches."""

    name = "my-check"

    def run(self, root: str | Path) -> list[Finding]:
        findings = []
        for source in iter_files(root, [".py"]):
            findings.append(
                make_finding(
                    check=self.name,
                    rule="my-check",
                    title="What is wrong, in plain words",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    file=source.relative,
                    line=1,
                    explanation="Why it is wrong.",
                    impact="What could happen because of it.",
                    fix_prompt=fix_prompt_for(f"{source.relative}:1", "fix the thing."),
                )
            )
        return findings
```

**2. Register it** in `src/vibecheck/checks/__init__.py`: add it to the tuple in `run_checks` and to
`__all__`. A check that raises is reported as `failed` and the rest of the scan carries on, so one
broken check cannot hide every other result.

**3. Add two tests** to `tests/test_checks.py`: one project where it must fire, one where it must
not. `samples/clean_app` exists so a new check can be checked for false alarms too.

**4. Use the shared pieces**: `iter_files` walks a project without following it into `.venv` or
`node_modules`, `parse_python` gives you a syntax tree or `None`, and `fix_prompt_for` writes the
copy-paste prompt in the format the report expects.

`vibecheck scan` prints the check's status next to every other check, so a check that did not run
never looks like a check that passed.

## Development

```bash
python -m pytest tests -q     # the whole suite
python -m ruff check src tests
```

The suite needs `bandit` and `ruff`, which `pip install -e ".[dev]"` installs. Tests that need a
scanner binary which is not installed check the parser or the missing-binary path instead of
failing.

GitHub Actions runs the tests on Windows and Linux, lints, and builds a report from the broken
sample on every push and pull request (`.github/workflows/ci.yml`).

```
src/vibecheck/
  cli.py            command handling
  detect.py         languages, frameworks and manifest files
  models.py         the Finding data model
  runners/          one module per external scanner
  checks/           our own nine rules
  merge.py          de-duplicate what several tools report
  masking.py        keep secrets out of the report and out of prompts
  explain.py        the optional local model pass
  report/           terminal, HTML and JSON output
  rules/            the bundled ESLint and Semgrep configurations
tests/
samples/            five broken projects and one clean one
```

Requires Python 3.11 or newer, and Node.js if you want the JavaScript checks.
