# VibeCheck

**Status: Phase 1 skeleton. Scanning is not implemented yet.**

VibeCheck is an open-source command-line tool (planned v0.1.0) for people who build
apps by asking AI and cannot read code well. Point it at a project folder and it will
produce a report that says what is broken, why it matters, and what to paste back into
an AI coding tool to fix it.

The core idea: proven static analysis scanners and clear rules find problems, and AI
(optional, local Ollama) only rewrites the explanations in simpler words. AI never
finds, adds, removes, or re-ranks findings. VibeCheck is not a substitute for testing:
it cannot prove an app is bug-free or that it does what the user wanted.

## What exists right now

This repository currently contains only the Phase 1 skeleton:

- `vibecheck --version` prints `vibecheck 0.1.0`.
- `vibecheck --help`, `vibecheck scan --help`, and `vibecheck doctor --help` print usage.
- `vibecheck doctor [--json]` shows which external scanners, Node.js/npm, and optional
  local Ollama are installed, with install hints. It never installs anything.
- `vibecheck scan <folder> ...` is a **placeholder**. It accepts the planned flags but
  prints a notice to standard error and exits with code 1. Nothing is scanned, no report
  is written, and nothing in the folder is created or changed.

Scanning, external runners, own checks, secret masking, HTML/JSON reports, and local AI
explanations are **not implemented yet** and do not work.

## Planned usage (future phases)

```
vibecheck scan <folder> [--no-ai] [--json] [--offline] [--output DIR]
                        [--ollama-model NAME] [--verbose]
vibecheck doctor [--json]
vibecheck --version
```

Planned scope for v0.1.0:

- Python and JavaScript/TypeScript projects, static analysis only, Windows-first and
  portable to Linux/macOS.
- External scanners (Ruff, Bandit, pip-audit, Gitleaks, Semgrep, ESLint, npm audit) plus
  VibeCheck's own checks for common AI-coding mistakes and missing API routes.
- One self-contained `report.html` saved outside the scanned folder, plus optional
  `findings.json`.
- Built-in plain-language templates for every rule; optional local Ollama rewrites that
  never change which findings exist, their order, or their fix prompts.

Planned safety rules: VibeCheck will never run, import, build, or install the scanned
project; never load its configs or plugins; never modify the scanned folder; mask
secrets; treat scanned text as untrusted data; and never send code or secrets to AI.
Internet checks that send package names or dependency metadata will be disclosed and
disabled by `--offline`. There is no telemetry.

## Development

- Python 3.11 or newer is required (built with Python 3.12).
- Runtime dependencies are pinned in `pyproject.toml` (`jinja2`, `markupsafe`,
  `packaging`).
- Dev tools are pinned in `constraints-dev.txt` (`pytest`, `mypy`, `ruff`).
- Source lives under `src/vibecheck/`. Phase 1 tests live under `tests/` and run
  with `.venv/bin/python -m pytest`; scanner samples and full documentation are
  added in later phases. Scanning is not implemented yet.

## License

MIT. See [LICENSE](LICENSE).
