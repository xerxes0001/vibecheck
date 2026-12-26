# VibeCheck

VibeCheck is a small command-line tool that runs friendly security and code-quality checks on
vibe-coded projects.

It is local and read-only: it reads your files, never imports or runs them, and installs nothing
into your project.

## Run it

```bash
pip install -e ".[dev]"
vibecheck doctor
vibecheck scan samples/insecure_app
vibecheck scan samples/leaky_app
python -m pytest tests -q
```

## Commands

- `vibecheck doctor` checks your environment.
- `vibecheck scan <path>` scans a project and reports what it finds.

## What it checks

Five external scanners do the work, each driven through one shared subprocess helper in
`runners/base.py`:

- Ruff covers Python errors and code quality.
- Bandit covers Python security problems.
- pip-audit reports known vulnerabilities in the packages a `requirements.txt` declares. It runs
  with `--disable-pip`, so it never builds an environment or installs the project's dependencies;
  it only compares the declared versions against the advisory database.
- Gitleaks finds hardcoded secrets.
- Semgrep runs the rules bundled in `src/vibecheck/rules/semgrep.yml`, so a scan never contacts
  the Semgrep registry. The rules cover the mistakes AI-written code tends to make: `eval`,
  `exec`, shell commands built from strings, TLS checking turned off, Django `mark_safe`, debug
  mode left on, `innerHTML`, and CORS open to every origin.

### Secrets are never printed in full

Gitleaks reports where a secret is and which rule matched. The value itself is shown as a short
recognisable fragment, such as `AKIA************B3VC`, and the raw value is never written to the
report. Bandit quotes the offending value back in its own messages, so those messages are masked
the same way before they reach the report.

If a runner's binary is not installed it reports status `missing` instead of raising. If a check
does not apply to the project, or cannot run safely, the report says so and names the check
instead of claiming a clean result.

Detection lists the languages, frameworks and manifest files it finds in `pyproject.toml`,
`requirements.txt` and `package.json`, and falls back to file extensions when a project has no
manifest.

Output is a rich text report grouped by severity, with a count table, one card per finding, and a
line naming which checks ran and which did not. There is no AI explanation layer, no HTML report
and no JSON output yet.

Requires Python 3.11 or newer. The suite has 28 tests and runs with pytest.

Two deliberately broken samples are included: `samples/insecure_app` for Python code problems and
`samples/leaky_app` for leaked credentials and JavaScript risks. Both are handy for trying the
scanner, and the tests use them.
