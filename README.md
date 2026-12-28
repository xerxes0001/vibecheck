# VibeCheck

VibeCheck is a small command-line tool that runs friendly security and code-quality checks on
vibe-coded projects. You point it at a folder, and it writes a report that says what is broken,
why it matters, and what to paste back into your AI to fix it.

It is local and read-only: it reads your files, never imports or runs them, and installs nothing
into your project.

## Run it

```bash
pip install -e ".[dev]"
vibecheck doctor
vibecheck scan samples/leaky_app
python -m pytest tests -q
```

`vibecheck scan <folder>` writes `vibecheck-report.html` in the folder you ran it from. Use
`--out path/to/report.html` to put it somewhere else, `--json` to also write `findings.json`, and
`--offline` to skip the one check that needs the network. The report is never written inside the
folder being scanned.

## Commands

- `vibecheck doctor` checks which scanners are installed.
- `vibecheck scan <path>` scans a project, prints a summary, and writes the HTML report.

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
- Semgrep runs the rules bundled in `src/vibecheck/rules/semgrep.yml`, so a scan never contacts
  the Semgrep registry. The rules cover the mistakes AI-written code tends to make: `eval`,
  `exec`, shell commands built from strings, TLS checking turned off, Django `mark_safe`, debug
  mode left on, `innerHTML`, and CORS open to every origin.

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
the same way before they reach the report.

If a runner's binary is not installed it reports status `missing` instead of raising. If a check
does not apply to the project, or cannot run safely, the report says so and names the check
instead of claiming a clean result.

## The report

One self-contained HTML file, with its styles and its copy buttons inline, so it opens by
double-clicking and needs no network.

- Three counts at the top, in plain words: Fix now, Fix soon, Minor.
- A checks table naming which scanners ran, which were skipped and why.
- One card per problem: where it is, what is wrong, what could happen, and a **Copy fix prompt**
  button that puts a ready-to-paste instruction on the clipboard.
- A short glossary explaining any technical word that appears in the findings.
- A footer saying plainly what the report cannot tell you.

Everything taken from the scanned project is escaped before it reaches the page.

Detection lists the languages, frameworks and manifest files it finds in `pyproject.toml`,
`requirements.txt` and `package.json`, and falls back to file extensions when a project has no
manifest.

### Optional plain-language explanations

Every finding already carries a written explanation, so the tool works with no AI at all. If
[Ollama](https://ollama.com) is running on the same machine, `vibecheck scan` asks the local model to
rewrite each explanation more simply:

```bash
ollama pull llama3.2
vibecheck scan myapp
```

The model may only rewrite words. It cannot add a finding, remove one, change a severity or change
the order, and the report says which findings were rewritten and by which model. `--no-ai` keeps
the built-in explanations, `--ai-model` picks the model and `--ollama-url` says where Ollama is
listening. If no local model is running, the scan carries on without it and the checks table says so
instead of pretending the AI ran.

Requires Python 3.11 or newer, and Node.js if you want the JavaScript checks. The suite has 71
tests and runs with pytest.

Four deliberately broken samples are included, and the tests use all of them:

- `samples/insecure_app` for Python code problems.
- `samples/leaky_app` for leaked credentials and JavaScript risks.
- `samples/insecure_js` for JavaScript mistakes: `eval`, `==`, an empty `catch`, unused
  variables, a duplicate key and unreachable code.
- `samples/vulnerable_js` for an out-of-date npm dependency.
- `samples/messy_app` for all nine of the checks above, firing at once.
