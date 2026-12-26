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
python -m pytest tests -q
```

## Commands

- `vibecheck doctor` checks your environment.
- `vibecheck scan <path>` scans a project and reports what it finds.

## What it checks

Ruff, bandit and pip-audit do the actual scanning, as external binaries driven through one shared
subprocess helper in `runners/base.py`.

- Ruff covers Python errors and code quality.
- Bandit covers Python security problems.
- pip-audit reports known vulnerabilities in the packages a `requirements.txt` declares. It runs
  with `--disable-pip`, so it never builds an environment or installs the project's dependencies;
  it only compares the declared versions against the advisory database.

If a runner's binary is not installed it reports status `missing` instead of raising. If a check
does not apply to the project, or cannot run safely, the report says so and names the check
instead of claiming a clean result.

Detection lists the languages, frameworks and manifest files it finds in `pyproject.toml`,
`requirements.txt` and `package.json`, and falls back to file extensions when a project has no
manifest.

Output is a rich text report grouped by severity, with a count table, one card per finding, and a
line naming which checks ran and which did not. There is no AI explanation layer and no JSON
output yet.

Requires Python 3.11 or newer. The suite has 16 tests and runs with pytest.
`samples/insecure_app` is a deliberately vulnerable sample: the tests use it, and it is handy for
trying the scanner.
