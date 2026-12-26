# VibeCheck clean sample

A small clean baseline project used to check that VibeCheck reports no findings
on ordinary, safe Python code. It is a test fixture only; there is nothing to
deploy, install or run here.

The pinned dependency in `requirements.txt` exists so the vulnerability scanner
has a real package to audit. Configuration reads environment variables with safe
defaults, and both variables are documented in `.env.example`.
