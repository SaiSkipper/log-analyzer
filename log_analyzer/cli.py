"""Command-line entry point: log-analyzer FILE [FILE ...] [options]."""

from __future__ import annotations

import argparse
import glob
import os
import sys
from datetime import datetime
from pathlib import Path

from . import __version__
from .analyzer import Thresholds, analyze, filter_entries, parse_date, parse_status_filter
from .parser import parse_files
from .report import FORMATS, render

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_FINDINGS = 3


def _date(value: str) -> datetime:
    try:
        return parse_date(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from None


def _until(value: str) -> datetime:
    try:
        return parse_date(value, end_of_day=True)
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from None


def _status(value: str):
    try:
        return parse_status_filter(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from None


def _positive(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log-analyzer",
        description="Analyze Apache/Nginx access logs: traffic statistics and suspicious activity.",
        epilog="Examples:\n"
        "  log-analyzer access.log\n"
        "  log-analyzer \"logs/*.log*\" --top 5 --status 5xx\n"
        "  log-analyzer access.log --format markdown --output report.md",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("files", nargs="+", help="log files or glob patterns (.gz supported)")
    parser.add_argument("-n", "--top", type=_positive, default=10, help="rows in each top list (default: 10)")
    parser.add_argument("-f", "--format", choices=FORMATS, default="text", help="output format (default: text)")
    parser.add_argument("-o", "--output", type=Path, help="write the report to a file instead of the screen")
    parser.add_argument("--since", type=_date, help="only requests at or after this date/time")
    parser.add_argument("--until", type=_until, help="only requests up to this date (inclusive) or time")
    parser.add_argument("--status", type=_status, help="only these status codes, e.g. 404, 5xx or 4xx,500")
    parser.add_argument("--brute-force-threshold", type=_positive, default=Thresholds.brute_force,
                        metavar="N", help="failed logins from one IP before it is flagged (default: %(default)s)")
    parser.add_argument("--scan-threshold", type=_positive, default=Thresholds.scanner,
                        metavar="N", help="404 responses from one IP before it is flagged (default: %(default)s)")
    parser.add_argument("--fail-on-findings", action="store_true",
                        help=f"exit with code {EXIT_FINDINGS} when something suspicious is found (for cron/CI)")
    parser.add_argument("--no-color", action="store_true", help="disable coloured output")
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def resolve_files(patterns: list[str]) -> tuple[list[Path], list[str]]:
    """Expand glob patterns ourselves, since the Windows shell does not do it."""
    found: list[Path] = []
    missing: list[str] = []
    for pattern in patterns:
        if Path(pattern).is_file():  # before the pattern check: a file may be called "access[1].log"
            found.append(Path(pattern))
        elif any(char in pattern for char in "*?["):
            matches = sorted(glob.glob(pattern, recursive=True))
            files = [Path(m) for m in matches if Path(m).is_file()]
            if files:
                found.extend(files)
            else:
                missing.append(pattern)
        else:
            missing.append(pattern)
    return list(dict.fromkeys(found)), missing


def _use_color(args: argparse.Namespace) -> bool:
    if args.no_color or args.output or args.format != "text" or "NO_COLOR" in os.environ:
        return False
    if not sys.stdout.isatty():
        return False
    if os.name == "nt":
        _enable_windows_ansi()
    return True


def _enable_windows_ansi() -> None:
    """Turn on ANSI colour codes in older Windows consoles (a no-op where already on)."""
    import ctypes

    kernel32 = ctypes.windll.kernel32
    handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
    mode = ctypes.c_ulong()
    if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
        kernel32.SetConsoleMode(handle, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    files, missing = resolve_files(args.files)
    for pattern in missing:
        print(f"log-analyzer: no such file: {pattern}", file=sys.stderr)
    if missing:
        return EXIT_ERROR

    if args.output and any(args.output.resolve() == file.resolve() for file in files):
        print(f"log-analyzer: {args.output} is one of the logs, choose another name for the report", file=sys.stderr)
        return EXIT_ERROR

    try:
        parsed = parse_files(files)
    except OSError as error:
        print(f"log-analyzer: cannot read logs: {error}", file=sys.stderr)
        return EXIT_ERROR
    for name in parsed.damaged:
        print(f"log-analyzer: {name} is cut off or damaged, only its first part was read", file=sys.stderr)
    if not parsed.entries and parsed.malformed:
        print(f"log-analyzer: none of the {parsed.malformed:,} lines look like a web server access log "
              "(Apache/Nginx combined or common format). Is this the right file?", file=sys.stderr)
        return EXIT_ERROR

    entries = filter_entries(parsed.entries, since=args.since, until=args.until, status=args.status)
    thresholds = Thresholds(brute_force=args.brute_force_threshold, scanner=args.scan_threshold)
    report = analyze(entries, top=args.top, thresholds=thresholds, malformed=parsed.malformed)
    output = render(report, args.format, color=_use_color(args))

    if args.output:
        try:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(output, encoding="utf-8")
        except OSError as error:
            print(f"log-analyzer: cannot save the report: {error}", file=sys.stderr)
            return EXIT_ERROR
        print(f"Report saved to {args.output} ({len(report.findings)} security findings)")
    else:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        print(output)

    if args.fail_on_findings and report.findings:
        return EXIT_FINDINGS
    return EXIT_OK
