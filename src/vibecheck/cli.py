"""Command-line interface for VibeCheck."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Sequence

from . import __version__
from .errors import VibeCheckError

__all__ = ["main"]


def _cmd_scan(args: argparse.Namespace) -> int:
    """Run a scan and print the terminal report."""
    from .report.terminal import render_terminal
    from .scan import run_scan

    execution = run_scan(
        args.folder,
        offline=bool(args.offline),
        no_ai=bool(args.no_ai),
        json_output=bool(args.json),
        output=args.output,
        ollama_model=args.ollama_model,
        verbose=bool(args.verbose),
    )
    report = render_terminal(
        execution.result,
        output_dir=execution.output_dir,
        json_path=execution.json_path,
    )
    sys.stdout.write(report if report.endswith("\n") else report + "\n")
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    """Print the tool/environment status produced by the doctor module."""
    # Imported lazily so --help/--version stay lightweight and independent.
    from .tools import run_doctor

    output = run_doctor(as_json=bool(args.json))
    sys.stdout.write(output)
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vibecheck",
        description=(
            "Plain-language static analysis reports for apps built with AI help. "
            "Scans a project folder and writes a report outside it."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"vibecheck {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    scan_parser = subparsers.add_parser(
        "scan",
        help="scan a project folder and write a report outside it",
        description=(
            "Scan a project folder with static checks and print a plain-language "
            "report outside the scanned folder."
        ),
    )
    scan_parser.add_argument("folder", help="project folder to scan")
    scan_parser.add_argument(
        "--no-ai",
        action="store_true",
        help="skip optional local AI rewriting of explanations",
    )
    scan_parser.add_argument(
        "--json",
        action="store_true",
        help="also write findings.json in the output folder",
    )
    scan_parser.add_argument(
        "--offline",
        action="store_true",
        help="disable every internet-bound check (local Ollama remains available)",
    )
    scan_parser.add_argument(
        "--output",
        metavar="DIR",
        help="write report files to DIR instead of a sibling folder",
    )
    scan_parser.add_argument(
        "--ollama-model",
        metavar="NAME",
        help="use this local Ollama model for simpler explanations",
    )
    scan_parser.add_argument(
        "--verbose",
        action="store_true",
        help="show extra progress details while scanning",
    )
    scan_parser.set_defaults(handler=_cmd_scan)

    doctor_parser = subparsers.add_parser(
        "doctor",
        help="show which scanners and tools are installed",
        description=(
            "Check for installed external scanners, Node.js/npm, and optional local "
            "Ollama, and show install hints. Never installs anything."
        ),
    )
    doctor_parser.add_argument(
        "--json",
        action="store_true",
        help="print the tool status as JSON",
    )
    doctor_parser.set_defaults(handler=_cmd_doctor)

    return parser


def _print_error(exc: VibeCheckError) -> None:
    message = str(exc).strip() or f"{type(exc).__name__}: unknown error"
    print(message, file=sys.stderr)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the VibeCheck CLI and return a process exit code."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    handler: Callable[[argparse.Namespace], int] = args.handler
    try:
        return handler(args)
    except VibeCheckError as exc:
        _print_error(exc)
        return exc.exit_code
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
