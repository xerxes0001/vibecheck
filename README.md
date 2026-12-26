# VibeCheck

VibeCheck is a small command-line tool that runs friendly security and code-quality checks on
vibe-coded projects.

It is early: only the `doctor` command and project detection exist so far.

## Run it

```bash
pip install -e ".[dev]"
python -m vibecheck.cli doctor
python -m pytest tests -q
```
