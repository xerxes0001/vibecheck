#!/usr/bin/env python3
"""Adversarial scanner stand-in used by process-boundary tests."""

from __future__ import annotations

import sys
import time


def token() -> str:
    return "".join(("AKIA", "1234567890", "B3VCAB"))


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "malformed"
    if mode == "malformed":
        sys.stdout.buffer.write(b'{"broken":\xff' + token().encode("utf-8"))
        return 0
    if mode == "oversized":
        sys.stdout.write("x" * 100_000 + token())
        return 0
    if mode == "stderr":
        sys.stderr.write("scanner error: " + token())
        return 3
    if mode == "sleep":
        time.sleep(30)
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
