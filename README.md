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

Ruff and bandit do the actual scanning, as external binaries driven through one shared subprocess
helper in `runners/base.py`. If a runner's binary is not installed, it reports status `missing`
instead of raising.

Detection lists the languages, frameworks and manifest files it finds in `pyproject.toml`,
`requirements.txt` and `package.json`, and falls back to file extensions when a project has no
manifest.

Output is a rich text report grouped by severity, with a count table and one card per finding.
There is no AI explanation layer and no JSON output yet.

Requires Python 3.11 or newer. The suite has 10 tests and runs with pytest.
`samples/insecure_app` is a deliberately vulnerable sample: the tests use it, and it is handy for
trying the scanner.
